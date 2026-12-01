//! Every Credits component in a window, with switches for theme and density.
//!
//! ```text
//! cargo run -p xcr-ui --example gallery
//! ```

use eframe::egui;
use xcr_ui::gallery::{self, GalleryState};
use xcr_ui::{Density, Palette, SegmentedControl, Theme};

fn main() -> eframe::Result {
    eframe::run_native(
        "Credits components",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1180.0, 900.0]),
            ..Default::default()
        },
        Box::new(|cc| {
            xcr_ui::install_fonts(&cc.egui_ctx);
            Ok(Box::new(App::default()))
        }),
    )
}

#[derive(Default)]
struct App {
    dark: usize,
    density: usize,
    state: GalleryState,
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let density = if self.density == 0 {
            Density::Desktop
        } else {
            Density::Phone
        };
        let theme = Theme::new(Palette::for_mode(self.dark == 1), density);
        ctx.set_visuals(theme.visuals());
        egui::TopBottomPanel::top("switches").show(ctx, |ui| {
            ui.horizontal(|ui| {
                let _ = SegmentedControl::new(&mut self.dark, &["Light", "Dark"]).show(ui, &theme);
                let _ = SegmentedControl::new(&mut self.density, &["Desktop", "Phone"])
                    .show(ui, &theme);
            });
        });
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(theme.pal.bg))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let width = if density == Density::Phone {
                        390.0
                    } else {
                        ui.available_width()
                    };
                    ui.set_max_width(width);
                    gallery::show(ui, &theme, &mut self.state);
                });
            });
    }
}
