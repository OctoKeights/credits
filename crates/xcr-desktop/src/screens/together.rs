//! Together (`docs/DESIGN.md` §7): held payments, group pledges, polls and burn receipts. The
//! cards themselves live in [`crate::together_tab`].

use eframe::egui;

use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;
use crate::together_tab::{self, TogetherUi};

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut TogetherUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Together", Screen::Together.blurb(), |_| {});
    together_tab::render(ui, cx, st);
}
