//! Trade (`docs/DESIGN.md` §7): Swap (best of pool and order book, and several trades at
//! once), Orders (limit orders, the book, the spread bot and listing a token), Other coins
//! (cross-chain swaps and their status) and Cash (bank-transfer trades, step by step).

use eframe::egui;
use xcr_ui::{Icon, space};

use crate::backend::UserCommand;
use crate::exchange::{self, ExchangeUiState};
use crate::kit;
use crate::nav::{Screen, TRADE_SEGMENTS};
use crate::shell::Cx;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, ex: &mut ExchangeUiState, segment: &mut usize) {
    let th = cx.th;
    kit::page_header(ui, &th, "Trade", Screen::Trade.blurb(), |ui| {
        if kit::icon_action(ui, &th, Icon::Refresh, "Refresh prices and orders").clicked() {
            cx.send(UserCommand::RefreshExchangeNow);
        }
    });
    kit::segments(ui, &th, segment, &TRADE_SEGMENTS);
    ui.add_space(space::MD);
    match *segment {
        0 => {
            exchange::market_bar(ui, cx, ex);
            exchange::swap_segment(ui, cx, ex);
        }
        1 => {
            exchange::market_bar(ui, cx, ex);
            exchange::orders_segment(ui, cx, ex);
        }
        2 => crate::atomic_swap::render_atomic_swap_subtab(ui, cx, &mut ex.atomic_ui),
        _ => crate::p2p_fiat::render_p2p_fiat_subtab(ui, cx, &mut ex.fiat_ui),
    }
}
