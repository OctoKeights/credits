//! The full-screen QR scanner: live camera preview, a viewfinder, and Cancel.
//!
//! Frames come from the platform [`Camera`]; decoding happens off the UI thread in
//! [`Scanner`]. When a code is found the text goes to the Send screen's recipient field.

use std::sync::Arc;

use egui::{Align2, Color32, FontId, Id, Pos2, Rect, Sense, Stroke, TextureHandle, Vec2};

use super::theme::{BODY, SPACE_L, SUBHEAD, TITLE, TOUCH};
use crate::core::{Camera, GrayFrame, Scanner};
use crate::runner::Insets;

#[derive(Default)]
pub struct State {
    scanner: Option<Arc<Scanner>>,
    error: Option<String>,
    texture: Option<(u64, TextureHandle)>,
    open: bool,
}

impl State {
    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self, ctx: &egui::Context, camera: &Arc<dyn Camera>) {
        self.close();
        self.open = true;
        let c = ctx.clone();
        match Scanner::start(Arc::clone(camera), Arc::new(move || c.request_repaint())) {
            Ok(s) => self.scanner = Some(s),
            Err(e) => self.error = Some(e),
        }
    }

    pub fn close(&mut self) {
        if let Some(s) = self.scanner.take() {
            s.stop();
        }
        self.error = None;
        self.texture = None;
        self.open = false;
    }

    /// Draws the scanner. Returns the decoded text once a code is found.
    pub fn show(&mut self, ctx: &egui::Context, insets: Insets) -> Option<String> {
        if !self.open {
            return None;
        }
        if let Some(text) = self.scanner.as_ref().and_then(|s| s.take_result()) {
            self.close();
            return Some(text);
        }
        if let Some((n, frame)) = self.scanner.as_ref().and_then(|s| s.latest())
            && self.texture.as_ref().is_none_or(|(seen, _)| *seen != n)
        {
            let img = upright_image(&frame);
            match &mut self.texture {
                Some((seen, tex)) => {
                    tex.set(img, egui::TextureOptions::LINEAR);
                    *seen = n;
                }
                None => {
                    let tex = ctx.load_texture("qr_preview", img, egui::TextureOptions::LINEAR);
                    self.texture = Some((n, tex));
                }
            }
        }

        let error = self
            .error
            .clone()
            .or_else(|| self.scanner.as_ref().and_then(|s| s.error()));
        let screen = ctx.screen_rect();
        let mut cancel = false;
        egui::Area::new(Id::new("qr_scanner"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
                let p = ui.painter_at(rect);
                p.rect_filled(rect, 0, Color32::BLACK);

                // Camera preview, scaled to fill the screen like the system camera.
                if let Some((_, tex)) = &self.texture {
                    let size = tex.size_vec2();
                    let scale = (rect.width() / size.x).max(rect.height() / size.y);
                    let shown = Rect::from_center_size(rect.center(), size * scale);
                    p.image(
                        tex.id(),
                        shown,
                        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                        Color32::WHITE,
                    );
                }

                // Viewfinder: dim everything outside a square, with bright corners.
                let side = (rect.width() - 2.0 * 48.0).clamp(200.0, 300.0);
                let finder = Rect::from_center_size(rect.center(), Vec2::splat(side));
                let dim = Color32::from_black_alpha(150);
                for r in [
                    Rect::from_min_max(rect.min, Pos2::new(rect.max.x, finder.min.y)),
                    Rect::from_min_max(Pos2::new(rect.min.x, finder.max.y), rect.max),
                    Rect::from_min_max(
                        Pos2::new(rect.min.x, finder.min.y),
                        Pos2::new(finder.min.x, finder.max.y),
                    ),
                    Rect::from_min_max(
                        Pos2::new(finder.max.x, finder.min.y),
                        Pos2::new(rect.max.x, finder.max.y),
                    ),
                ] {
                    p.rect_filled(r, 0, dim);
                }
                corners(&p, finder, Stroke::new(4.0_f32, Color32::WHITE));

                let top = rect.min.y + insets.top + SPACE_L * 2.0;
                p.text(
                    Pos2::new(rect.center().x, top),
                    Align2::CENTER_TOP,
                    "Scan a QR code",
                    FontId::proportional(TITLE),
                    Color32::WHITE,
                );
                let parts = self.scanner.as_ref().map_or((0, 0), |s| s.part_progress());
                let hint = match (&error, &self.texture) {
                    (Some(e), _) => e.clone(),
                    (None, None) => String::from("Starting the camera…"),
                    (None, Some(_)) if parts.1 > 0 => format!(
                        "Got {} of {} codes. Keep pointing at the other phone.",
                        parts.0, parts.1
                    ),
                    (None, Some(_)) => {
                        String::from("Point it at a Credits address or payment link")
                    }
                };
                let galley = p.layout(
                    hint,
                    FontId::proportional(SUBHEAD + 1.0),
                    Color32::from_gray(225),
                    rect.width() - 64.0,
                );
                let at = Pos2::new(
                    rect.center().x - galley.size().x / 2.0,
                    finder.max.y + SPACE_L,
                );
                p.galley(at, galley, Color32::WHITE);

                // Cancel, clear of the home indicator.
                let w = (rect.width() - 64.0).min(360.0);
                let btn = Rect::from_center_size(
                    Pos2::new(
                        rect.center().x,
                        rect.max.y - insets.bottom - SPACE_L - TOUCH / 2.0,
                    ),
                    Vec2::new(w, TOUCH + 4.0),
                );
                let resp = ui.interact(btn, Id::new("qr_cancel"), Sense::click());
                // Dark and nearly opaque, so the label stays readable over any camera image.
                let fill = Color32::from_black_alpha(if resp.hovered() { 235 } else { 200 });
                p.rect_filled(btn, 255, fill);
                p.text(
                    btn.center(),
                    Align2::CENTER_CENTER,
                    if error.is_some() { "Close" } else { "Cancel" },
                    FontId::proportional(BODY + 1.0),
                    Color32::WHITE,
                );
                resp.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Cancel")
                });
                cancel = resp.clicked();
            });
        if cancel {
            self.close();
        }
        None
    }
}

/// The frame as an upright greyscale image.
fn upright_image(f: &GrayFrame) -> egui::ColorImage {
    let (w, h) = (f.width, f.height);
    let (uw, uh) = f.upright_size();
    let mut out = vec![0u8; uw * uh];
    for y in 0..h {
        for x in 0..w {
            let (ux, uy) = match f.rotation % 360 {
                90 => (h - 1 - y, x),
                180 => (w - 1 - x, h - 1 - y),
                270 => (y, w - 1 - x),
                _ => (x, y),
            };
            out[uy * uw + ux] = f.data[y * w + x];
        }
    }
    egui::ColorImage::from_gray([uw, uh], &out)
}

fn corners(p: &egui::Painter, r: Rect, s: Stroke) {
    let l = 32.0;
    for (c, dx, dy) in [
        (r.left_top(), 1.0, 1.0),
        (r.right_top(), -1.0, 1.0),
        (r.left_bottom(), 1.0, -1.0),
        (r.right_bottom(), -1.0, -1.0),
    ] {
        p.line_segment([c, c + Vec2::new(dx * l, 0.0)], s);
        p.line_segment([c, c + Vec2::new(0.0, dy * l)], s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_turned_upright() {
        // 3x2 frame, sensor mounted 90 degrees clockwise.
        let f = GrayFrame {
            width: 3,
            height: 2,
            data: Arc::new(vec![1, 2, 3, 4, 5, 6]),
            rotation: 90,
        };
        let img = upright_image(&f);
        assert_eq!(img.size, [2, 3]);
        let px: Vec<u8> = img.pixels.iter().map(|c| c.r()).collect();
        // Rotating [[1,2,3],[4,5,6]] clockwise gives [[4,1],[5,2],[6,3]].
        assert_eq!(px, vec![4, 1, 5, 2, 6, 3]);
    }
}
