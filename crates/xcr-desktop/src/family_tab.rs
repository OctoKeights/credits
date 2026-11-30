//! Family Pockets (on the Wallet tab) and the vault guardian key (on the Savings Vault tab).
//!
//! The wallet logic is shared with Credits Mobile (`xcr_cli::family`, `xcr_cli::guardian`).
//! This module draws the cards and runs actions on the backend thread. Setting up, changing or
//! ending a pocket, paying from one, approving a child's request and registering a guardian key
//! all go through [`review`] first.

use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use xcr_cli::family::{FamilyAction, PocketView};
use xcr_cli::guardian::{GuardianAction, GuardianStatus};
use xcr_cli::payments::{KeyStatus, PaymentsCtx};
use xcr_sdk::family_pockets::{FamilyJoinCode, key_fingerprint};
use xcr_sdk::guardian_keys::{GUARDIAN_ROTATION_DELAY_SECS, GuardianRecord};
use xcr_sdk::{ZeroizingSeed, format_utc_minute, parse_decimal_xcr};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state,
    seed_rpc_endpoint, set_toast,
};
use crate::review::{self, Review};
use crate::theme_qr::{ThemePalette, primary_button};

/// How long a Family Pocket lasts.
const DURATIONS: [(&str, u64); 5] = [
    ("1 day", 86_400),
    ("1 week", 7 * 86_400),
    ("30 days", 30 * 86_400),
    ("90 days", 90 * 86_400),
    ("1 year", 365 * 86_400),
];

/// Input boxes on the Family and guardian cards.
pub struct FamilyUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    guardian_loaded_for: Option<(Address, ActiveNetworkMode)>,
    join_in: String,
    setup_name: String,
    setup_cap: String,
    setup_duration: usize,
    ask_in: String,
    /// Per child: the cap box and the end-date choice of its "Change" form.
    change_cap: String,
    change_duration: usize,
    my_name: String,
    pocket_in: String,
    pay_to: String,
    pay_amount: String,
    ask_to: String,
    ask_amount: String,
    ask_note: String,
}

impl Default for FamilyUi {
    fn default() -> Self {
        Self {
            loaded_for: None,
            guardian_loaded_for: None,
            join_in: String::new(),
            setup_name: String::new(),
            setup_cap: String::from("20"),
            setup_duration: 2,
            ask_in: String::new(),
            change_cap: String::new(),
            change_duration: 2,
            my_name: String::new(),
            pocket_in: String::new(),
            pay_to: String::new(),
            pay_amount: String::new(),
            ask_to: String::new(),
            ask_amount: String::new(),
            ask_note: String::new(),
        }
    }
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

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn send(cmd_tx: &Sender<UserCommand>, action: FamilyAction) {
    let _ = cmd_tx.send(UserCommand::Family(action));
}

fn ctx_for<'a>(
    app_dir: &'a Path,
    snap: &UiSnapshot,
    unlocked_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
) -> PaymentsCtx<'a> {
    PaymentsCtx {
        seed: unlocked_seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|z| *z.as_bytes()),
        node: seed_rpc_endpoint(snap.active_mode),
        dir: app_dir,
        network: network_label(snap.active_mode),
        now_unix: now_unix(),
    }
}

/// Runs a Family action on the backend thread and shows the outcome.
pub(crate) fn handle(
    action: FamilyAction,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
) {
    let snap = read_state(state);
    let ctx = ctx_for(app_dir, &snap, unlocked_seed);
    let quiet = action.is_background();
    let mut view = snap.family.clone();
    let res = xcr_cli::family::run(action, &ctx, &mut view);
    mutate_state(state, |st| {
        st.family = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

/// Runs a guardian action on the backend thread and shows the outcome.
pub(crate) fn handle_guardian(
    action: GuardianAction,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
) {
    let snap = read_state(state);
    let ctx = ctx_for(app_dir, &snap, unlocked_seed);
    let quiet = action.is_background();
    let mut view = snap.guardian.clone();
    let res = xcr_cli::guardian::run(action, &ctx, &mut view);
    mutate_state(state, |st| {
        st.guardian = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

fn muted(ui: &mut egui::Ui, pal: &ThemePalette, text: impl Into<String>) {
    ui.add(egui::Label::new(RichText::new(text.into()).small().color(pal.muted)).wrap());
}

fn status_color(pal: &ThemePalette, s: KeyStatus) -> egui::Color32 {
    match s {
        KeyStatus::Active => pal.green,
        KeyStatus::UsedUp => pal.gold,
        KeyStatus::Expired | KeyStatus::Revoked => pal.muted,
    }
}

fn pocket_summary(snap: &UiSnapshot, p: &PocketView) -> String {
    match p.spent {
        Some(s) => format!(
            "Spent {} of {} · {} left · Ends {} UTC",
            snap.display_amount(s),
            snap.display_amount(p.cap),
            snap.display_amount(p.left()),
            format_utc_minute(p.expiry_unix)
        ),
        None => format!(
            "Up to {} · Ends {} UTC",
            snap.display_amount(p.cap),
            format_utc_minute(p.expiry_unix)
        ),
    }
}

fn recent_payments(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, p: &PocketView) {
    if p.recent.is_empty() {
        muted(ui, pal, "No payments yet.");
        return;
    }
    for s in p.recent.iter().take(5) {
        muted(
            ui,
            pal,
            format!(
                "{} · {} to {}",
                format_utc_minute(s.unix),
                snap.display_amount(s.amount),
                s.to.short_hex()
            ),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Family Pockets
// ---------------------------------------------------------------------------------------------

/// Draws the Family Pockets card.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut FamilyUi,
    cmd_tx: &Sender<UserCommand>,
    pal: &ThemePalette,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        send(cmd_tx, FamilyAction::Refresh);
    }
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new("👪 Family Pockets").size(15.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("↻ Refresh").clicked() {
                    send(cmd_tx, FamilyAction::Refresh);
                }
            });
        });
        muted(
            ui,
            pal,
            "Give a child or teen their own key to spend from your wallet, up to a cap and until \
             an end date. You see what they spend, approve anything bigger, and can change or \
             end it at any time. Their key stays on their phone.",
        );
        if let Some(p) = &snap.family.my_pocket {
            my_pocket(ui, snap, pal, st, cmd_tx, p);
        }
        new_pocket_notice(ui, snap, pal, cmd_tx);
        for p in &snap.family.children {
            child_row(ui, snap, pal, st, p);
        }
        opened_ask(ui, snap, pal, cmd_tx);
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Set up a pocket for a child")
            .id_salt("family_set_up")
            .show(ui, |ui| set_up_form(ui, snap, pal, st));
        if !snap.family.children.is_empty() {
            egui::CollapsingHeader::new("Approve a request from your child")
                .id_salt("family_approve")
                .show(ui, |ui| {
                    muted(
                        ui,
                        pal,
                        "Paste the request your child sent you (xcrfamilyask1_…).",
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut st.ask_in)
                            .hint_text("xcrfamilyask1_…")
                            .desired_width(f32::INFINITY),
                    );
                    let ok = st.ask_in.trim().starts_with("xcrfamilyask1_");
                    if primary_button(ui, pal, "Open request", ok).clicked() {
                        send(
                            cmd_tx,
                            FamilyAction::OpenAsk {
                                code: st.ask_in.trim().to_owned(),
                            },
                        );
                        st.ask_in.clear();
                    }
                });
        }
        if snap.family.my_pocket.is_none() {
            egui::CollapsingHeader::new("Join a parent's Family Pocket")
                .id_salt("family_join")
                .show(ui, |ui| join_form(ui, snap, pal, st, cmd_tx));
        }
    });
}

fn new_pocket_notice(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    let Some((name, code)) = &snap.family.new_pocket else {
        return;
    };
    ui.add_space(6.0);
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new(format!(
                "Give {name} this pocket text to add in their app (Join a parent's Family Pocket)."
            ))
            .small()
            .strong()
            .color(pal.gold),
        );
        muted(
            ui,
            pal,
            "It holds no secret: only their phone can spend with it. You can copy it again from \
             their pocket below.",
        );
        ui.horizontal(|ui| {
            if ui.button("📋 Copy pocket text").clicked() {
                ui.ctx().copy_text(code.clone());
            }
            if ui.button("Done").clicked() {
                send(cmd_tx, FamilyAction::DismissNewPocket);
            }
        });
    });
}

fn child_row(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut FamilyUi,
    p: &PocketView,
) {
    let now = now_unix();
    let status = p.status(now);
    ui.add_space(4.0);
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&p.name).strong());
            ui.label(
                RichText::new(status.label())
                    .small()
                    .strong()
                    .color(status_color(pal, status)),
            );
            if status != KeyStatus::Revoked {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("End").clicked() {
                        review::request(ui.ctx(), end_review(snap, p));
                    }
                    if ui.button("📋 Pocket text").clicked() {
                        ui.ctx().copy_text(p.code.clone());
                    }
                });
            }
        });
        muted(ui, pal, pocket_summary(snap, p));
        egui::CollapsingHeader::new("Recent spending")
            .id_salt(("family_recent", p.session_id))
            .show(ui, |ui| recent_payments(ui, snap, pal, p));
        if status != KeyStatus::Revoked {
            egui::CollapsingHeader::new("Change the cap or end date")
                .id_salt(("family_change", p.session_id))
                .show(ui, |ui| change_form(ui, snap, pal, st, p));
        }
    });
}

fn end_review(snap: &UiSnapshot, p: &PocketView) -> Review {
    Review::new(
        "You're ending a Family Pocket",
        "End pocket",
        UserCommand::Family(FamilyAction::End {
            session_id: p.session_id,
        }),
    )
    .hero(p.name.clone())
    .line(
        "Spent so far",
        p.spent
            .map_or_else(|| String::from("unknown"), |s| snap.display_amount(s)),
    )
    .line("Network", network_label(snap.active_mode))
    .warn("Their key stops working at once. To give them a pocket again, set up a new one.")
}

fn change_form(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut FamilyUi,
    p: &PocketView,
) {
    ui.horizontal(|ui| {
        ui.label("New cap (XCR)");
        ui.add(
            egui::TextEdit::singleline(&mut st.change_cap)
                .hint_text(p.cap.format_display())
                .desired_width(120.0),
        );
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Ends in");
        for (i, (label, _)) in DURATIONS.iter().enumerate() {
            ui.selectable_value(&mut st.change_duration, i, *label);
        }
    });
    let typed = st.change_cap.trim();
    let cap = if typed.is_empty() {
        Some(p.cap)
    } else {
        parse_decimal_xcr(typed).filter(|a| !a.is_zero())
    };
    let (label, ok) = match cap {
        None => ("Enter a cap above zero", false),
        Some(_) => ("Review change", true),
    };
    if primary_button(ui, pal, label, ok).clicked()
        && let Some(cap) = cap
    {
        let (dur, secs) = DURATIONS[st.change_duration.min(DURATIONS.len() - 1)];
        let expiry = now_unix().saturating_add(secs);
        let mut r = Review::new(
            "You're changing a Family Pocket",
            "Change pocket",
            UserCommand::Family(FamilyAction::Change {
                session_id: p.session_id,
                cap,
                expiry_unix: expiry,
            }),
        )
        .hero(format!("Up to {}", snap.display_amount(cap)))
        .line("For", p.name.clone())
        .line("Cap now", snap.display_amount(p.cap))
        .line(
            "Ends",
            format!("in {dur} ({} UTC)", format_utc_minute(expiry)),
        )
        .line("Network", network_label(snap.active_mode));
        if let Some(spent) = p.spent {
            r = r.line("Already spent", snap.display_amount(spent));
            if cap <= spent {
                r = r.warn("That's no more than they've already spent, so they can't spend anything more until you raise it.");
            }
        }
        review::request(
            ui.ctx(),
            r.warn("The cap counts everything spent since you set the pocket up, fees included. They keep the same key: nothing to re-share."),
        );
        st.change_cap.clear();
    }
}

fn set_up_form(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut FamilyUi) {
    muted(
        ui,
        pal,
        "On your child's phone, open Family Pockets and make a join code. Paste it here.",
    );
    ui.add(
        egui::TextEdit::singleline(&mut st.join_in)
            .hint_text("xcrfamilyjoin1_…")
            .desired_width(f32::INFINITY),
    );
    let join = FamilyJoinCode::parse(&st.join_in);
    if let Some(j) = &join {
        ui.label(
            RichText::new(format!(
                "{} · check these match on their phone: {}",
                j.name,
                key_fingerprint(&j.child_key)
            ))
            .strong(),
        );
    } else if !st.join_in.trim().is_empty() {
        ui.label(
            RichText::new("That isn't a Family Pocket join code.")
                .small()
                .color(pal.red),
        );
    }
    ui.columns(2, |c| {
        c[0].label("Name (optional)");
        c[0].add(
            egui::TextEdit::singleline(&mut st.setup_name)
                .hint_text(join.as_ref().map_or("Maya", |j| j.name.as_str()))
                .desired_width(f32::INFINITY),
        );
        c[1].label("Cap (XCR, fees included)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.setup_cap)
                .hint_text("20")
                .desired_width(f32::INFINITY),
        );
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Lasts");
        for (i, (label, _)) in DURATIONS.iter().enumerate() {
            ui.selectable_value(&mut st.setup_duration, i, *label);
        }
    });
    let cap = parse_decimal_xcr(st.setup_cap.trim()).filter(|a| !a.is_zero());
    let (label, ok) = match (&join, cap) {
        (None, _) => ("Paste a join code", false),
        (_, None) => ("Enter a cap", false),
        _ => ("Review pocket", true),
    };
    if primary_button(ui, pal, label, ok).clicked()
        && let (Some(j), Some(cap)) = (join, cap)
    {
        let (dur, secs) = DURATIONS[st.setup_duration.min(DURATIONS.len() - 1)];
        let name = if st.setup_name.trim().is_empty() {
            j.name.clone()
        } else {
            st.setup_name.trim().to_owned()
        };
        let r = Review::new(
            "You're setting up a Family Pocket",
            "Set up pocket",
            UserCommand::Family(FamilyAction::SetUp {
                code: st.join_in.trim().to_owned(),
                name: name.clone(),
                cap,
                valid_for_secs: secs,
            }),
        )
        .hero(format!("Up to {}", snap.display_amount(cap)))
        .line("For", name)
        .line("Their key", key_fingerprint(&j.child_key))
        .line("Lasts", dur)
        .line(
            "Fee per payment",
            format!("{} (counts toward the cap)", fee().format_display()),
        )
        .line("Network", network_label(snap.active_mode))
        .address(
            "Their own address",
            xcr_types::Hash32(j.child_address.0).to_hex(),
        )
        .warn("Check the four groups match on their phone, so you know the code came from them.")
        .warn("They spend straight from your wallet, up to the cap, until it ends or you end it.");
        review::request(ui.ctx(), r);
        st.join_in.clear();
        st.setup_name.clear();
    }
}

fn opened_ask(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    let Some(a) = &snap.family.opened_ask else {
        return;
    };
    ui.add_space(6.0);
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new(format!(
                "{} asks you to pay {}",
                a.child_name,
                snap.display_amount(a.amount)
            ))
            .strong(),
        );
        if !a.note.is_empty() {
            muted(ui, pal, format!("\"{}\"", a.note));
        }
        muted(ui, pal, format!("To {}", a.to));
        if a.already_paid {
            ui.label(
                RichText::new("You've already paid this request.")
                    .small()
                    .color(pal.gold),
            );
        }
        ui.horizontal(|ui| {
            if !a.already_paid && primary_button(ui, pal, "Review payment", true).clicked() {
                let r = Review::new(
                    format!("You're paying for {}", a.child_name),
                    format!("Pay {}", a.amount.format_display()),
                    UserCommand::Family(FamilyAction::ApproveAsk {
                        code: a.code.clone(),
                    }),
                )
                .hero(a.amount.format_display())
                .address("To", a.to.clone())
                .line("Asked by", a.child_name.clone())
                .line(
                    "Note",
                    if a.note.is_empty() {
                        "—".into()
                    } else {
                        a.note.clone()
                    },
                )
                .line("Network fee (at most)", fee().format_display())
                .line("From", "Your wallet")
                .warn("Payments can't be undone. Check who it's for.");
                review::request(ui.ctx(), r);
            }
            if ui.button("Decline").clicked() {
                send(cmd_tx, FamilyAction::CloseOpened);
            }
        });
    });
}

// ---------------------------------------------------------------------------------------------
// The child's side
// ---------------------------------------------------------------------------------------------

fn join_form(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut FamilyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    muted(
        ui,
        pal,
        "1. Make a join code and show it to your parent. 2. Paste the pocket text they give you.",
    );
    ui.horizontal(|ui| {
        ui.label("Your name");
        ui.add(
            egui::TextEdit::singleline(&mut st.my_name)
                .hint_text("Maya")
                .desired_width(160.0),
        );
        let ok = !st.my_name.trim().is_empty();
        if primary_button(ui, pal, "Make join code", ok).clicked() {
            send(
                cmd_tx,
                FamilyAction::MakeJoinCode {
                    name: st.my_name.trim().to_owned(),
                },
            );
        }
    });
    if let Some(j) = &snap.family.join_code {
        pal.well_frame(10, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(format!("Join code for {}", j.name)).strong());
            ui.label(
                RichText::new(format!("Check with your parent: {}", j.fingerprint))
                    .strong()
                    .color(pal.gold),
            );
            if ui.button("📋 Copy join code").clicked() {
                ui.ctx().copy_text(j.code.clone());
            }
        });
        ui.label("Pocket text from your parent");
        ui.add(
            egui::TextEdit::singleline(&mut st.pocket_in)
                .hint_text("xcrlimitkey1_…")
                .desired_width(f32::INFINITY),
        );
        let ok = st.pocket_in.trim().starts_with("xcrlimitkey1_");
        if primary_button(ui, pal, "Add pocket", ok).clicked() {
            send(
                cmd_tx,
                FamilyAction::ImportPocket {
                    code: st.pocket_in.trim().to_owned(),
                },
            );
            st.pocket_in.clear();
        }
    }
}

fn my_pocket(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut FamilyUi,
    cmd_tx: &Sender<UserCommand>,
    p: &PocketView,
) {
    let status = p.status(now_unix());
    ui.add_space(6.0);
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new("Your Family Pocket").strong());
            ui.label(
                RichText::new(status.label())
                    .small()
                    .strong()
                    .color(status_color(pal, status)),
            );
        });
        muted(ui, pal, format!("{} · {}", p.name, pocket_summary(snap, p)));
        egui::CollapsingHeader::new("Recent spending")
            .id_salt("family_my_recent")
            .show(ui, |ui| recent_payments(ui, snap, pal, p));
        if status != KeyStatus::Active {
            return;
        }
        ui.add_space(4.0);
        ui.label(RichText::new("Pay from your pocket").strong());
        ui.columns(2, |c| {
            c[0].add(
                egui::TextEdit::singleline(&mut st.pay_to)
                    .hint_text("@shop or xcr1_…")
                    .desired_width(f32::INFINITY),
            );
            c[1].add(
                egui::TextEdit::singleline(&mut st.pay_amount)
                    .hint_text("Amount (XCR)")
                    .desired_width(f32::INFINITY),
            );
        });
        let amount = parse_decimal_xcr(st.pay_amount.trim()).filter(|a| !a.is_zero());
        let to = st.pay_to.trim().to_owned();
        let too_much =
            amount.is_some_and(|a| p.spent.is_some() && a.saturating_add(fee()) > p.left());
        let (label, ok) = if to.is_empty() {
            ("Enter who you're paying", false)
        } else if amount.is_none() {
            ("Enter an amount", false)
        } else if too_much {
            ("More than you have left: ask instead", false)
        } else {
            ("Review payment", true)
        };
        if primary_button(ui, pal, label, ok).clicked()
            && let Some(amount) = amount
        {
            let r = Review::new(
                "You're paying from your Family Pocket",
                format!("Pay {}", amount.format_display()),
                UserCommand::Family(FamilyAction::Pay {
                    to: to.clone(),
                    amount,
                }),
            )
            .hero(amount.format_display())
            .address("To", to)
            .line("Network fee", fee().format_display())
            .line(
                "Left after",
                snap.display_amount(
                    p.left()
                        .checked_sub(amount.saturating_add(fee()))
                        .unwrap_or(Amount::ZERO),
                ),
            )
            .warn("Payments can't be undone. Your parent can see this payment.");
            review::request(ui.ctx(), r);
            st.pay_amount.clear();
        }
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Ask your parent to pay for something bigger")
            .id_salt("family_ask")
            .show(ui, |ui| {
                ui.columns(2, |c| {
                    c[0].add(
                        egui::TextEdit::singleline(&mut st.ask_to)
                            .hint_text("@shop or address")
                            .desired_width(f32::INFINITY),
                    );
                    c[1].add(
                        egui::TextEdit::singleline(&mut st.ask_amount)
                            .hint_text("Amount (XCR)")
                            .desired_width(f32::INFINITY),
                    );
                });
                ui.add(
                    egui::TextEdit::singleline(&mut st.ask_note)
                        .hint_text("What's it for?")
                        .desired_width(f32::INFINITY),
                );
                let amount = parse_decimal_xcr(st.ask_amount.trim()).filter(|a| !a.is_zero());
                let ok = amount.is_some() && !st.ask_to.trim().is_empty();
                if primary_button(ui, pal, "Make request", ok).clicked()
                    && let Some(amount) = amount
                {
                    send(
                        cmd_tx,
                        FamilyAction::MakeAsk {
                            to: st.ask_to.trim().to_owned(),
                            amount,
                            note: st.ask_note.trim().to_owned(),
                        },
                    );
                }
                if !snap.family.ask_code.is_empty() {
                    muted(
                        ui,
                        pal,
                        "Send this to your parent. Nothing is paid until they approve it.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("📋 Copy request").clicked() {
                            ui.ctx().copy_text(snap.family.ask_code.clone());
                        }
                        if ui.button("Done").clicked() {
                            send(cmd_tx, FamilyAction::DismissAsk);
                            st.ask_to.clear();
                            st.ask_amount.clear();
                            st.ask_note.clear();
                        }
                    });
                }
            });
    });
}

// ---------------------------------------------------------------------------------------------
// Vault guardian key
// ---------------------------------------------------------------------------------------------

/// Draws the guardian key card on the Savings Vault tab.
pub fn render_guardian(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut FamilyUi,
    cmd_tx: &Sender<UserCommand>,
    pal: &ThemePalette,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.pocket_address, snap.active_mode);
    if st.guardian_loaded_for != Some(here) {
        st.guardian_loaded_for = Some(here);
        let _ = cmd_tx.send(UserCommand::Guardian(GuardianAction::Refresh));
    }
    let g = &snap.guardian;
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new("🛡 Vault guardian key").size(15.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("↻ Refresh").clicked() {
                    let _ = cmd_tx.send(UserCommand::Guardian(GuardianAction::Refresh));
                }
            });
        });
        muted(
            ui,
            pal,
            "A quantum-safe key that signs vault recoveries. Each of its 1,024 signatures is used \
             once, so this device keeps count. A wallet restored from its 24 words registers a \
             fresh one instead.",
        );
        let (text, warn) = guardian_status_text(g.status);
        ui.add(
            egui::Label::new(RichText::new(text).color(if warn { pal.gold } else { pal.text }))
                .wrap(),
        );
        if g.status.can_register()
            && primary_button(ui, pal, "Register a fresh guardian key", true).clicked()
        {
            review::request(ui.ctx(), guardian_review(snap, g.record.as_ref()));
        }
    });
}

/// What the card says for `status`, and whether it's a warning.
pub fn guardian_status_text(status: GuardianStatus) -> (String, bool) {
    match status {
        GuardianStatus::Unknown => (String::from("Checking…"), false),
        GuardianStatus::NoneRegistered => (
            String::from("No guardian key is registered for this wallet yet."),
            false,
        ),
        GuardianStatus::Ready {
            generation,
            signatures_left,
        } => (
            format!(
                "Ready on this device · key {generation} · {signatures_left} of 1,024 signatures left"
            ),
            false,
        ),
        GuardianStatus::WaitingForThisDevice {
            generation,
            active_from_unix,
        } => (
            format!(
                "Key {generation} from this device takes over on {} UTC. Until then the old key stays in force.",
                format_utc_minute(active_from_unix)
            ),
            false,
        ),
        GuardianStatus::WaitingFromElsewhere {
            generation,
            active_from_unix,
        } => (
            format!(
                "A new guardian key (key {generation}) that this device didn't make takes over on {} UTC. If you didn't register it on another device, someone has your 24 words: move your money to a new wallet now.",
                format_utc_minute(active_from_unix)
            ),
            true,
        ),
        GuardianStatus::NotOnThisDevice { generation } => (
            format!(
                "The guardian key in force (key {generation}) was made on another device, or before this wallet was restored, so this device won't sign with it. Register a fresh one here."
            ),
            true,
        ),
        GuardianStatus::UsedUp { generation } => (
            format!("Key {generation} has used all its signatures. Register a fresh one."),
            true,
        ),
    }
}

fn guardian_review(snap: &UiSnapshot, record: Option<&GuardianRecord>) -> Review {
    let generation = GuardianRecord::next_generation(record);
    let now = now_unix();
    let starts = GuardianRecord::start_time_for(record, now);
    let mut r = Review::new(
        "You're registering a fresh guardian key",
        "Register key",
        UserCommand::Guardian(GuardianAction::RegisterFresh),
    )
    .hero(format!("Guardian key {generation}"))
    .line("Made on", "This device")
    .line("Signed by", "Your wallet's own key")
    .line(
        "Takes over",
        if record.is_none() {
            String::from("At once")
        } else {
            format!("{} UTC", format_utc_minute(starts))
        },
    )
    .line("Network fee", "None")
    .line("Network", network_label(snap.active_mode));
    if record.is_some() {
        r = r.warn(format!(
            "A replacement waits {} hours, so someone with your 24 words can't swap it quietly. Until then the current key stays in force.",
            GUARDIAN_ROTATION_DELAY_SECS / 3_600
        ));
    }
    r.warn("The key lives on this device. If you lose it, register a fresh one from wherever you restore your wallet.")
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_cli::family::FamilySpend;
    use xcr_cli::guardian::GuardianView;
    use xcr_sdk::family_pockets::ChildKey;
    use xcr_types::Hash32;

    use super::*;

    fn harness(
        snap: UiSnapshot,
        tx: Sender<UserCommand>,
        mut st: FamilyUi,
        guardian: bool,
    ) -> Harness<'static> {
        let pal = ThemePalette::light();
        let h = Harness::builder()
            .with_size(egui::vec2(900.0, 1200.0))
            .build(move |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        if guardian {
                            render_guardian(ui, &snap, &mut st, &tx, &pal);
                        } else {
                            render(ui, &snap, &mut st, &tx, &pal);
                        }
                    });
                });
                review::show(ctx, &pal, &tx);
            });
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        h
    }

    fn unlocked() -> UiSnapshot {
        UiSnapshot {
            initialized: true,
            ..UiSnapshot::default()
        }
    }

    fn drain(rx: &mpsc::Receiver<UserCommand>) -> Vec<UserCommand> {
        rx.try_iter().collect()
    }

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(n).unwrap()
    }

    fn child(revoked: bool) -> PocketView {
        PocketView {
            session_id: Hash32([0x42; 32]),
            name: String::from("Maya"),
            other: Address::from_bytes([1; 32]),
            cap: xcr(20),
            expiry_unix: u64::MAX / 2,
            version: 0,
            spent: Some(xcr(3)),
            revoked,
            recent: vec![FamilySpend {
                to: Address::from_bytes([2; 32]),
                amount: xcr(3),
                fee: Amount::ZERO,
                unix: 1_900_000_000,
            }],
            code: String::from("xcrlimitkey1_00"),
        }
    }

    #[test]
    fn setting_up_a_pocket_shows_the_fingerprint_and_waits_for_the_review() {
        let (tx, rx) = mpsc::channel();
        let key = ChildKey::create();
        let child_pk = key.public_key(&[0x12; 32]);
        let code = FamilyJoinCode {
            name: String::from("Maya"),
            child_key: child_pk,
            child_address: Address::from_bytes([3; 32]),
        }
        .to_code();
        let st = FamilyUi {
            join_in: code.clone(),
            ..FamilyUi::default()
        };
        let mut h = harness(unlocked(), tx, st, false);
        h.run();
        assert!(matches!(
            drain(&rx).as_slice(),
            [UserCommand::Family(FamilyAction::Refresh)]
        ));
        h.get_by_label("Set up a pocket for a child").click();
        h.run();
        h.get_by_label("Review pocket").click();
        h.run();
        assert!(drain(&rx).is_empty(), "set up without a review");
        // The review repeats the key fingerprint to compare with the child's phone.
        assert!(
            h.query_by_label(key_fingerprint(&child_pk).as_str())
                .is_some()
        );
        h.get_by_label("Set up pocket").click();
        h.run();
        let sent = drain(&rx);
        assert!(
            matches!(
                sent.as_slice(),
                [UserCommand::Family(FamilyAction::SetUp { code: c, cap, valid_for_secs: 2_592_000, .. })]
                    if *c == code && *cap == xcr(20)
            ),
            "set-up command not sent as reviewed"
        );
    }

    #[test]
    fn ending_a_pocket_goes_through_the_review_and_shows_spending() {
        let (tx, rx) = mpsc::channel();
        let mut snap = unlocked();
        snap.family.children.push(child(false));
        let mut h = harness(snap, tx, FamilyUi::default(), false);
        h.run();
        drain(&rx);
        assert!(
            h.query_by_label_contains("Spent 3.00 XCR of 20.00 XCR")
                .is_some()
        );
        h.get_by_label("End").click();
        h.run();
        assert!(drain(&rx).is_empty(), "ended without a review");
        h.get_by_label("End pocket").click();
        h.run();
        assert!(matches!(
            drain(&rx).as_slice(),
            [UserCommand::Family(FamilyAction::End { session_id })] if *session_id == Hash32([0x42; 32])
        ));
    }

    #[test]
    fn registering_a_fresh_guardian_key_goes_through_the_review() {
        let (tx, rx) = mpsc::channel();
        let mut snap = unlocked();
        snap.guardian = GuardianView {
            status: GuardianStatus::NotOnThisDevice { generation: 1 },
            record: Some(GuardianRecord {
                generation: 1,
                root: Hash32([5; 32]),
                active_from_unix: 1_900_000_000,
                previous_root: Hash32::ZERO,
            }),
        };
        let mut h = harness(snap, tx, FamilyUi::default(), true);
        h.run();
        assert!(matches!(
            drain(&rx).as_slice(),
            [UserCommand::Guardian(GuardianAction::Refresh)]
        ));
        h.get_by_label("Register a fresh guardian key").click();
        h.run();
        assert!(drain(&rx).is_empty(), "registered without a review");
        assert!(h.query_by_label("Guardian key 2").is_some());
        h.get_by_label("Register key").click();
        h.run();
        assert!(matches!(
            drain(&rx).as_slice(),
            [UserCommand::Guardian(GuardianAction::RegisterFresh)]
        ));
    }

    #[test]
    fn a_key_registered_elsewhere_is_a_warning_and_a_ready_key_offers_nothing() {
        let (text, warn) = guardian_status_text(GuardianStatus::WaitingFromElsewhere {
            generation: 3,
            active_from_unix: 1_900_000_000,
        });
        assert!(warn && text.contains("24 words"));
        let (_, warn) = guardian_status_text(GuardianStatus::Ready {
            generation: 1,
            signatures_left: 1_000,
        });
        assert!(!warn);
        let (tx, _rx) = mpsc::channel();
        let mut snap = unlocked();
        snap.guardian.status = GuardianStatus::Ready {
            generation: 1,
            signatures_left: 1_000,
        };
        let mut h = harness(snap, tx, FamilyUi::default(), true);
        h.run();
        assert!(h.query_by_label("Register a fresh guardian key").is_none());
    }
}
