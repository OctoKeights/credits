//! "Exchange reserves" on the Send & Receive tab: check an exchange's proof of reserves, and
//! with your entry, that your own balance is counted.
//!
//! The wallet logic is shared with Credits Mobile, `xcr-cli` and `xcr-gateway`
//! (`xcr_cli::merchant`).

use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use xcr_cli::merchant::{MerchantAction, MerchantCtx, run};
use xcr_sdk::reserves::{RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX};
use xcr_sdk::{ZeroizingSeed, format_utc_minute};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state,
    seed_rpc_endpoint, set_toast,
};
use crate::theme_qr::{ThemePalette, primary_button};

/// Input boxes on the reserves card.
#[derive(Default)]
pub struct MerchantUi {
    open_next: Option<&'static str>,
    reserves_source: String,
    reserves_entry: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn network_label(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

fn send(cmd_tx: &Sender<UserCommand>, action: MerchantAction) {
    let _ = cmd_tx.send(UserCommand::Merchant(action));
}

/// Runs an action on the backend thread and shows the outcome.
pub(crate) fn handle(
    action: MerchantAction,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
) {
    let seed = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes());
    let snap = read_state(state);
    let ctx = MerchantCtx {
        seed,
        node: seed_rpc_endpoint(snap.active_mode),
        dir: app_dir,
        network: network_label(snap.active_mode),
        now_unix: now_unix(),
    };
    let quiet = action.is_background();
    let mut view = snap.merchant.clone();
    let res = run(action, &ctx, &mut view);
    mutate_state(state, |st| {
        st.merchant = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

/// Moves a reserves entry or report from the Send box to the reserves card.
pub fn take_code_from_send_box(st: &mut MerchantUi, send_to: &mut String) {
    let t = send_to.trim();
    let field = if t.starts_with(RESERVES_ENTRY_PREFIX) {
        &mut st.reserves_entry
    } else if t.starts_with(RESERVES_REPORT_PREFIX) || t.ends_with("/api/reserves") {
        &mut st.reserves_source
    } else {
        return;
    };
    *field = t.to_owned();
    st.open_next = Some("reserves");
    send_to.clear();
}

fn force_open(st: &mut MerchantUi, key: &str) -> Option<bool> {
    (st.open_next == Some(key)).then(|| {
        st.open_next = None;
        true
    })
}

/// Draws the reserves card after "More ways to pay".
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new("Exchange reserves")
            .size(17.0)
            .strong()
            .color(pal.text),
    );
    reserves_card(ui, snap, pal, st, cmd_tx);
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    ui.label(RichText::new(label).small());
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    );
}

// ---------------------------------------------------------------------------------------------
// Reserves
// ---------------------------------------------------------------------------------------------

fn reserves_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new("🏦 Check an exchange's reserves")
                .size(15.0)
                .strong(),
        );
        ui.label(
            RichText::new(
                "An exchange that holds XCR for you can prove it holds at least what it owes \
                 every customer, without showing anyone's balance. Check its report, and with \
                 your entry, that your own balance is counted.",
            )
            .small()
            .color(pal.muted),
        );
        egui::CollapsingHeader::new("Check a report")
            .id_salt("reserves")
            .open(force_open(st, "reserves"))
            .show(ui, |ui| {
                field(
                    ui,
                    "The exchange's report (web address, file, or the report itself)",
                    &mut st.reserves_source,
                    "http://exchange.example/api/reserves",
                );
                field(
                    ui,
                    "Your entry from the exchange (optional)",
                    &mut st.reserves_entry,
                    "xcrreserve1_…",
                );
                let ok = !st.reserves_source.trim().is_empty();
                if primary_button(
                    ui,
                    pal,
                    if ok {
                        "Check reserves"
                    } else {
                        "Add the report"
                    },
                    ok,
                )
                .clicked()
                {
                    send(
                        cmd_tx,
                        MerchantAction::CheckReserves {
                            report: st.reserves_source.trim().to_owned(),
                            entry: st.reserves_entry.trim().to_owned(),
                        },
                    );
                }
                if let Some(c) = &snap.merchant.reserves {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if c.ok {
                            "✔ Reserves check out"
                        } else {
                            "✖ Don't rely on this report"
                        })
                        .strong()
                        .color(if c.ok { pal.green } else { pal.red }),
                    );
                    ui.label(RichText::new(&c.message).small());
                    ui.label(
                        RichText::new(format!(
                            "{} · made {} · {} entries · held {} then, {} now · pockets {}",
                            c.label,
                            format_utc_minute(c.as_of_unix),
                            c.entries,
                            snap.display_amount(c.asset_total),
                            snap.display_amount(c.asset_total_now),
                            c.addresses.join(", ")
                        ))
                        .small()
                        .color(pal.muted),
                    );
                    if let Some(b) = c.your_balance {
                        ui.label(
                            RichText::new(format!(
                                "Your balance in it: {}",
                                snap.display_amount(b)
                            ))
                            .small(),
                        );
                    }
                    if ui.small_button("Clear").clicked() {
                        send(cmd_tx, MerchantAction::DismissReserves);
                    }
                }
            });
    });
}
