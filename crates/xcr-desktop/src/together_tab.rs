//! The Together tab: things people do with their money together.
//!
//! - **Held payments**: pay someone who may not have a wallet yet. They collect it with a claim
//!   ID; if they don't by the deadline, you take it back.
//! - **Group pledges**: people pool money towards a goal. It pays out only if the goal is
//!   reached; otherwise everyone gets their money back.
//! - **Burn receipts**: destroy XCR or a token for good, with a public memo and a receipt
//!   anyone can check.
//! - **Polls**: advisory only, and only on networks whose rules allow them (never mainnet). A
//!   poll changes no rule.
//!
//! Every action that signs goes through the review dialog (`docs/DESIGN.md`).

use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Color32, RichText};
use xcr_cli::community::{
    GroupPledgeView, HeldPaymentView, MAX_TITLE_BYTES, POLL_TOPICS, POLLS_CHANGE_NO_RULE,
    PledgeOutcome, PollChoice, PollView, UPGRADES_DOC_URL, poll_topic_label,
};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::backend::together::{MAX_DAYS, TogetherCommand};
use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::{ThemePalette, primary_button};

/// How often the tab re-reads pledges, polls and held payments while it's open.
const REFRESH_EVERY: Duration = Duration::from_secs(30);

pub struct TogetherUi {
    held_to: String,
    held_amount: String,
    held_days: u32,
    claim_input: String,
    pledge_title: String,
    pledge_for: String,
    pledge_goal: String,
    pledge_days: u32,
    join_id: String,
    join_amount: String,
    /// `None` burns XCR.
    burn_token: Option<(Hash32, String)>,
    burn_amount: String,
    burn_memo: String,
    burn_understood: bool,
    burn_lookup: String,
    poll_title: String,
    poll_topic: usize,
    poll_value: String,
    poll_days: u32,
    poll_delegate: String,
    last_refresh: Option<(Instant, ActiveNetworkMode)>,
}

impl Default for TogetherUi {
    fn default() -> Self {
        Self {
            held_to: String::new(),
            held_amount: String::from("10.00"),
            held_days: 7,
            claim_input: String::new(),
            pledge_title: String::new(),
            pledge_for: String::new(),
            pledge_goal: String::from("100.00"),
            pledge_days: 30,
            join_id: String::new(),
            join_amount: String::from("5.00"),
            burn_token: None,
            burn_amount: String::new(),
            burn_memo: String::new(),
            burn_understood: false,
            burn_lookup: String::new(),
            poll_title: String::new(),
            poll_topic: 0,
            poll_value: String::from("0"),
            poll_days: 7,
            poll_delegate: String::new(),
            last_refresh: None,
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

/// "in 3 days", "in 5 hours", "2 days ago".
pub fn when(unix: u64, now: u64) -> String {
    let (d, future) = if unix >= now {
        (unix - now, true)
    } else {
        (now - unix, false)
    };
    let span = match d {
        0..=89 => String::from("a minute"),
        90..=5_399 => format!("{} minutes", d.div_ceil(60)),
        5_400..=129_599 => format!("{} hours", d.div_ceil(3_600)),
        _ => format!("{} days", d.div_ceil(86_400)),
    };
    if future {
        format!("in {span}")
    } else {
        format!("{span} ago")
    }
}

/// A full address in the review groups of four; anything else (an @handle) on one line.
fn who(r: Review, label: &str, text: &str) -> Review {
    let t = text.trim();
    let hex = t.strip_prefix("xcr1_").unwrap_or(t);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        r.address(label, format!("xcr1_{hex}"))
    } else {
        r.line(label, t)
    }
}

fn short_id(id: &Hash32) -> String {
    let h = id.to_hex();
    format!("{}…{}", &h[..8], &h[56..])
}

fn days_picker(ui: &mut egui::Ui, id: &str, days: &mut u32, choices: &[u32]) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(format!("{days} days"))
        .show_ui(ui, |ui| {
            for &d in choices {
                ui.selectable_value(days, d, format!("{d} days"));
            }
        });
}

fn field(ui: &mut egui::Ui, label: &str, text: &mut String, hint: &str) {
    let th = xcr_ui::Theme::of(ui.ctx(), xcr_ui::Density::Desktop);
    xcr_ui::TextField::new(label, text).hint(hint).show(ui, &th);
}

fn copy_row(ui: &mut egui::Ui, pal: &ThemePalette, label: &str, value: &str) {
    kit::copy_field(ui, &kit::theme(pal), label, value, true);
}

pub fn render(ui: &mut egui::Ui, cx: &Cx, st: &mut TogetherUi) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    let send = |c: TogetherCommand| {
        let _ = cmd_tx.send(UserCommand::Together(c));
    };
    let due = st
        .last_refresh
        .is_none_or(|(t, m)| t.elapsed() >= REFRESH_EVERY || m != snap.active_mode);
    if due && !snap.locked {
        st.last_refresh = Some((Instant::now(), snap.active_mode));
        send(TogetherCommand::Refresh);
    }
    ui.ctx().request_repaint_after(REFRESH_EVERY);
    let t = &snap.together;
    let now = now();

    ui.horizontal(|ui| {
        if !t.loaded {
            ui.spinner();
            ui.label(RichText::new("Loading…").small().color(pal.muted));
        } else if let Some(e) = &t.error {
            ui.label(
                RichText::new(format!("Couldn't refresh everything: {e}"))
                    .small()
                    .color(pal.red),
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if kit::icon_action(ui, &kit::theme(pal), xcr_ui::Icon::Refresh, "Refresh").clicked() {
                st.last_refresh = Some((Instant::now(), snap.active_mode));
                send(TogetherCommand::Refresh);
            }
        });
    });

    // Polls exist only where the network's rules accept them. Mainnet never does.
    let left = |ui: &mut egui::Ui, st: &mut TogetherUi| {
        held_payments_card(ui, snap, st, cmd_tx, pal, now);
        burn_card(ui, snap, st, cmd_tx, pal);
    };
    let right = |ui: &mut egui::Ui, st: &mut TogetherUi| {
        group_pledges_card(ui, snap, st, pal, now);
        if t.polls_allowed {
            polls_card(ui, snap, st, pal, now);
        }
    };
    if kit::wide(ui) {
        kit::columns(ui, 2, |c| {
            left(&mut c[0], st);
            right(&mut c[1], st);
        });
    } else {
        left(ui, st);
        right(ui, st);
    }
}

// ---------------------------------------------------------------------------------------------
// Held payments
// ---------------------------------------------------------------------------------------------

fn held_payments_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut TogetherUi,
    cmd_tx: &mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
    now: u64,
) {
    kit::card(ui, &kit::theme(pal), "Held payments", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Pay someone who may not have a wallet yet. They collect it with a claim ID you send them. If they haven't by the deadline, you can take it back.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mut make = |ui: &mut egui::Ui| {
            field(
                ui,
                "Their address or @handle",
                &mut st.held_to,
                "xcr1_… (their full address) or @name",
            );
            ui.horizontal(|ui| {
                ui.label("Amount:");
                ui.add(
                    egui::TextEdit::singleline(&mut st.held_amount)
                        .margin(egui::Margin::symmetric(8, 6))
                        .desired_width(90.0),
                );
                ui.label("XCR, claimable for");
                days_picker(ui, "held_days", &mut st.held_days, &[1, 3, 7, 30, MAX_DAYS]);
            });
            let amount = xcr_sdk::parse_decimal_xcr(st.held_amount.trim()).filter(|a| !a.is_zero());
            let ready = amount.is_some() && !st.held_to.trim().is_empty();
            let label = match (amount, st.held_to.trim().is_empty()) {
                (_, true) => String::from("Enter who it's for"),
                (None, _) => String::from("Enter an amount"),
                (Some(a), _) => format!("Hold {}", a.format_display()),
            };
            if primary_button(ui, pal, &label, ready).clicked()
                && let Some(a) = amount
            {
                let cmd = UserCommand::Together(TogetherCommand::CreateHeld {
                    recipient: st.held_to.clone(),
                    amount_str: st.held_amount.clone(),
                    days: st.held_days,
                });
                let r = Review::new(
                    "You're holding a payment",
                    format!("Hold {}", a.format_display()),
                    cmd,
                )
                .hero(a.format_display());
                let r = who(r, "For", &st.held_to)
                    .line("They can claim it", format!("for {} days", st.held_days))
                    .line("If they don't", "you can take it back after that")
                    .line("Network fee", fee().format_display())
                    .warn("Only they can claim it, with the claim ID. Send it to them yourself once it's made.")
                    .warn("Check the address character by character: a payment held for the wrong address can only come back to you after the deadline.");
                review::request(ui.ctx(), r);
            }
            if let Some(id) = snap.together.latest_held {
                copy_row(ui, pal, "Claim ID to send them:", &id.to_hex());
            }
        };
        let claim_input = &mut st.claim_input;
        let mut claim = |ui: &mut egui::Ui| {
            ui.label(RichText::new("Someone held a payment for you?").strong());
            field(
                ui,
                "Paste the claim ID they sent",
                claim_input,
                "64 characters",
            );
            let ok = claim_input.trim().len() == 64;
            if primary_button(
                ui,
                pal,
                if ok { "Claim it" } else { "Paste a claim ID" },
                ok,
            )
            .clicked()
            {
                let _ = cmd_tx.send(UserCommand::RedeemGiftOrHeldPayment {
                    code_or_id: claim_input.trim().to_owned(),
                });
            }
            ui.add(
                egui::Label::new(
                    RichText::new("Claiming is free, and works even if this wallet is brand new.")
                        .small()
                        .color(pal.muted),
                )
                .wrap(),
            );
        };
        if ui.available_width() >= 640.0 {
            ui.columns(2, |cols| {
                make(&mut cols[0]);
                claim(&mut cols[1]);
            });
        } else {
            make(ui);
            ui.separator();
            claim(ui);
        }

        let held = &snap.together.held;
        if !held.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new("Your held payments").strong());
            for h in held.iter().take(20) {
                held_row(ui, snap, h, pal, now);
            }
        }
    });
}

fn held_row(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    h: &HeldPaymentView,
    pal: &ThemePalette,
    now: u64,
) {
    use xcr_cli::community::HeldStatus;
    use xcr_ui::{Icon, StatusChip, Tone};
    let th = kit::theme(pal);
    let r = &h.record;
    let chip = match h.status {
        HeldStatus::Claimed => StatusChip::new(Tone::Success, Icon::Confirmed, "Claimed"),
        HeldStatus::Reclaimed => StatusChip::new(Tone::Neutral, Icon::Undo, "Taken back"),
        _ if h.can_take_back(now) => {
            StatusChip::new(Tone::Warning, Icon::Timer, "Expired: yours to take back")
        }
        HeldStatus::Waiting => StatusChip::held(),
        _ => StatusChip::new(Tone::Neutral, Icon::Info, h.status.label()),
    };
    let sub = if h.status == HeldStatus::Waiting && !h.can_take_back(now) {
        format!(
            "For {} \u{00b7} expires {}",
            r.recipient.short_hex(),
            when(r.expiry_unix, now)
        )
    } else {
        format!("For {}", r.recipient.short_hex())
    };
    ui.horizontal(|ui| {
        let actions_w = 200.0_f32.min(ui.available_width() * 0.45);
        let left_w = ui.available_width() - actions_w;
        ui.allocate_ui_with_layout(
            egui::vec2(left_w, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    ui.label(kit::figure(snap.display_amount(r.amount), pal.text));
                    chip.show(ui, &th);
                });
                ui.add(
                    egui::Label::new(xcr_ui::TextRole::Subhead.text(sub).color(pal.text_muted))
                        .truncate(),
                );
            },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if h.can_take_back(now) && kit::secondary(ui, &th, Icon::Undo, "Take back").clicked() {
                let cmd = UserCommand::Together(TogetherCommand::TakeBack {
                    claim_id: r.claim_id,
                });
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're taking back a held payment",
                        format!("Take back {}", r.amount.format_display()),
                        cmd,
                    )
                    .hero(r.amount.format_display())
                    .line("It was for", r.recipient.short_hex())
                    .line("It expired", when(r.expiry_unix, now))
                    .line("Network fee", "None"),
                );
            }
            if h.status == HeldStatus::Waiting
                && kit::tertiary(ui, &th, "Copy claim ID")
                    .on_hover_text("Send this to the person it's for")
                    .clicked()
            {
                ui.ctx().copy_text(r.claim_id.to_hex());
            }
        });
    });
    kit::divider(ui, &th);
}

// ---------------------------------------------------------------------------------------------
// Group pledges
// ---------------------------------------------------------------------------------------------

fn group_pledges_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut TogetherUi,
    pal: &ThemePalette,
    now: u64,
) {
    let t = &snap.together;
    kit::card(ui, &kit::theme(pal), "Group pledges", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Pool money towards a goal. It pays out only if the goal is reached by the deadline. Otherwise everyone gets their money back. Nobody can stop it or send it anywhere else.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mut open = |ui: &mut egui::Ui| {
            ui.label(RichText::new("Start one").strong());
            field(
                ui,
                "What it's for",
                &mut st.pledge_title,
                "e.g. New roof for the hall",
            );
            field(
                ui,
                "Who receives it if the goal is reached",
                &mut st.pledge_for,
                "@name or a registered address",
            );
            ui.horizontal(|ui| {
                ui.label("Goal:");
                ui.add(
                    egui::TextEdit::singleline(&mut st.pledge_goal)
                        .margin(egui::Margin::symmetric(8, 6))
                        .desired_width(90.0),
                );
                ui.label("XCR within");
                days_picker(
                    ui,
                    "pledge_days",
                    &mut st.pledge_days,
                    &[7, 14, 30, 60, MAX_DAYS],
                );
            });
            let title = st.pledge_title.trim();
            let goal = xcr_sdk::parse_decimal_xcr(st.pledge_goal.trim()).filter(|a| !a.is_zero());
            let missing = if title.is_empty() {
                Some("Say what it's for")
            } else if title.len() > MAX_TITLE_BYTES {
                Some("Shorten the title")
            } else if st.pledge_for.trim().is_empty() {
                Some("Enter who receives it")
            } else if goal.is_none() {
                Some("Enter a goal")
            } else {
                None
            };
            if primary_button(
                ui,
                pal,
                missing.unwrap_or("Open the pledge"),
                missing.is_none(),
            )
            .clicked()
                && let Some(g) = goal
            {
                let cmd = UserCommand::Together(TogetherCommand::CreatePledge {
                    beneficiary: st.pledge_for.clone(),
                    title: title.to_owned(),
                    goal_str: st.pledge_goal.clone(),
                    days: st.pledge_days,
                });
                let r = Review::new("You're opening a group pledge", "Open the pledge", cmd)
                    .hero(format!("Goal {}", g.format_display()))
                    .line("For", title);
                let r = who(r, "Pays", &st.pledge_for)
                    .line("Deadline", format!("in {} days", st.pledge_days))
                    .line("Cost to open", "Free")
                    .warn("If the goal is reached, everything pledged goes to the receiver. If not, every backer gets their money back. Once open, it can't be changed or cancelled.");
                review::request(ui.ctx(), r);
            }
            if let Some(id) = t.latest_pledge {
                copy_row(ui, pal, "Share this ID with backers:", &id.to_hex());
            }
        };
        let join_id = &mut st.join_id;
        let join_amount = &mut st.join_amount;
        let mut join = |ui: &mut egui::Ui| {
            ui.label(RichText::new("Back one").strong());
            field(ui, "Pledge ID", join_id, "64 characters, or pick one below");
            ui.horizontal(|ui| {
                ui.label("Amount:");
                ui.add(
                    egui::TextEdit::singleline(join_amount)
                        .margin(egui::Margin::symmetric(8, 6))
                        .desired_width(90.0),
                );
                ui.label("XCR");
            });
            let known = xcr_cli::community::parse_id(join_id, "id")
                .ok()
                .and_then(|id| t.pledges.iter().find(|p| p.id == id));
            if let Some(p) = known {
                ui.label(
                    RichText::new(format!(
                        "“{}”: {} of {}",
                        p.title,
                        p.pledged.format_display(),
                        p.goal.format_display()
                    ))
                    .small()
                    .color(pal.muted),
                );
            }
            let amount = xcr_sdk::parse_decimal_xcr(join_amount.trim()).filter(|a| !a.is_zero());
            let open = known.is_none_or(|p| p.outcome == PledgeOutcome::Open);
            let missing = if join_id.trim().len() != 64 {
                Some("Enter a pledge ID")
            } else if !open {
                Some("This pledge has closed")
            } else if amount.is_none() {
                Some("Enter an amount")
            } else {
                None
            };
            if primary_button(ui, pal, missing.unwrap_or("Pledge"), missing.is_none()).clicked()
                && let Some(a) = amount
            {
                let cmd = UserCommand::Together(TogetherCommand::JoinPledge {
                    id_hex: join_id.trim().to_owned(),
                    amount_str: join_amount.clone(),
                });
                let mut r = Review::new(
                    "You're backing a group pledge",
                    format!("Pledge {}", a.format_display()),
                    cmd,
                )
                .hero(a.format_display());
                r = match known {
                    Some(p) => r
                        .line("Pledge", p.title.clone())
                        .line(
                            "So far",
                            format!(
                                "{} of {}",
                                p.pledged.format_display(),
                                p.goal.format_display()
                            ),
                        )
                        .line("Deadline", when(p.deadline_unix, now)),
                    None => r.line("Pledge ID", join_id.trim().to_owned()),
                };
                r = r.line("Network fee", fee().format_display()).warn(
                    "Your money is held until the pledge closes. It goes to the receiver if the goal is reached, or comes back to you if it isn't. You can't take it out early.",
                );
                review::request(ui.ctx(), r);
            }
        };
        if ui.available_width() >= 640.0 {
            ui.columns(2, |cols| {
                open(&mut cols[0]);
                join(&mut cols[1]);
            });
        } else {
            open(ui);
            ui.separator();
            join(ui);
        }

        if !t.pledges.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new("Pledges on this network").strong());
            for p in t.pledges.iter().take(30) {
                pledge_row(ui, snap, p, st, pal, now);
            }
        } else if t.loaded {
            ui.label(
                RichText::new("No group pledges yet.")
                    .small()
                    .color(pal.muted),
            );
        }
    });
}

fn pledge_row(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    p: &GroupPledgeView,
    st: &mut TogetherUi,
    pal: &ThemePalette,
    now: u64,
) {
    pal.well_frame(10, 6).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&p.title).strong());
            if snap.together.is_mine(&p.id) {
                ui.label(RichText::new("yours").small().color(pal.blue));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (txt, col) = match p.outcome {
                    PledgeOutcome::Funded => (p.outcome.label().to_owned(), pal.green),
                    PledgeOutcome::Refunded => (p.outcome.label().to_owned(), pal.muted),
                    PledgeOutcome::Open if now >= p.deadline_unix => {
                        (String::from("Deadline passed"), pal.gold)
                    }
                    PledgeOutcome::Open => {
                        (format!("Ends {}", when(p.deadline_unix, now)), pal.text)
                    }
                };
                ui.label(RichText::new(txt).small().color(col));
            });
        });
        ui.add(
            egui::ProgressBar::new(p.progress())
                .desired_height(8.0)
                .fill(if p.pledged >= p.goal {
                    pal.btn_green
                } else {
                    pal.btn
                }),
        );
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} of {}",
                    snap.display_amount(p.pledged),
                    p.goal.format_display()
                ))
                .small()
                .color(pal.muted),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if p.can_close(now) && ui.button("Close it").clicked() {
                    let cmd = UserCommand::Together(TogetherCommand::ClosePledge { id: p.id });
                    review::request(
                        ui.ctx(),
                        Review::new("You're closing a group pledge", "Close it", cmd)
                            .line("Pledge", p.title.clone())
                            .line(
                                "Pledged",
                                format!(
                                    "{} of {}",
                                    p.pledged.format_display(),
                                    p.goal.format_display()
                                ),
                            )
                            .line("What happens", p.close_effect())
                            .line("Network fee", "None"),
                    );
                }
                if p.outcome == PledgeOutcome::Open && ui.small_button("Back this").clicked() {
                    st.join_id = p.id.to_hex();
                }
                if ui
                    .small_button("ID")
                    .on_hover_text(short_id(&p.id))
                    .clicked()
                {
                    ui.ctx().copy_text(p.id.to_hex());
                }
            });
        });
    });
}

// ---------------------------------------------------------------------------------------------
// Burn receipts
// ---------------------------------------------------------------------------------------------

fn burn_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut TogetherUi,
    cmd_tx: &mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
) {
    let t = &snap.together;
    kit::card(ui, &kit::theme(pal), "Burn receipts", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Destroy XCR or some of a token's supply for good, with a public memo. You get a receipt anyone can check against the chain.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mut burn = |ui: &mut egui::Ui| {
            ui.horizontal(|ui| {
                ui.label("Burn:");
                let current = st
                    .burn_token
                    .as_ref()
                    .map_or_else(|| String::from("XCR"), |(_, t)| t.clone());
                egui::ComboBox::from_id_salt("burn_what")
                    .selected_text(current)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(st.burn_token.is_none(), "XCR")
                            .clicked()
                        {
                            st.burn_token = None;
                        }
                        for a in snap.exchange.assets.iter().filter(|a| a.owner_balance > 0) {
                            let on = st
                                .burn_token
                                .as_ref()
                                .is_some_and(|(id, _)| *id == a.asset_id);
                            if ui
                                .selectable_label(
                                    on,
                                    format!("{} (you hold {})", a.ticker, a.owner_balance),
                                )
                                .clicked()
                            {
                                st.burn_token = Some((a.asset_id, a.ticker.clone()));
                            }
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut st.burn_amount)
                        .hint_text(if st.burn_token.is_some() {
                            "units"
                        } else {
                            "XCR"
                        })
                        .margin(egui::Margin::symmetric(8, 6))
                        .desired_width(100.0),
                );
            });
            field(
                ui,
                &format!("Public memo (up to {MAX_TITLE_BYTES} characters)"),
                &mut st.burn_memo,
                "e.g. Retiring the unsold tickets",
            );
            ui.checkbox(
                &mut st.burn_understood,
                "I understand this destroys it for good. Nobody can bring it back.",
            );
            let what = match &st.burn_token {
                None => xcr_sdk::parse_decimal_xcr(st.burn_amount.trim())
                    .filter(|a| !a.is_zero())
                    .map(|a| a.format_display()),
                Some((_, tk)) => st
                    .burn_amount
                    .trim()
                    .replace(',', "")
                    .parse::<u64>()
                    .ok()
                    .filter(|u| *u > 0)
                    .map(|u| format!("{u} {tk}")),
            };
            let memo_ok = st.burn_memo.trim().len() <= MAX_TITLE_BYTES;
            let missing = if what.is_none() {
                Some(String::from("Enter an amount"))
            } else if !memo_ok {
                Some(String::from("Shorten the memo"))
            } else if !st.burn_understood {
                Some(String::from("Tick the box to continue"))
            } else {
                None
            };
            let label = missing
                .clone()
                .unwrap_or_else(|| format!("Burn {} forever", what.clone().unwrap_or_default()));
            let fill = if missing.is_none() {
                pal.btn_red
            } else {
                pal.input
            };
            let fg = if missing.is_none() {
                Color32::WHITE
            } else {
                pal.muted
            };
            let clicked = ui
                .add_sized(
                    [ui.available_width(), 40.0],
                    egui::Button::new(RichText::new(&label).strong().color(fg))
                        .fill(fill)
                        .sense(if missing.is_none() {
                            egui::Sense::click()
                        } else {
                            egui::Sense::hover()
                        }),
                )
                .clicked();
            if clicked && let Some(w) = what {
                let cmd = UserCommand::Together(TogetherCommand::Burn {
                    token: st.burn_token.clone(),
                    amount_str: st.burn_amount.clone(),
                    memo: st.burn_memo.trim().to_owned(),
                });
                let memo = st.burn_memo.trim();
                review::request(
                    ui.ctx(),
                    Review::new("You're destroying this for good", format!("Burn {w} forever"), cmd)
                        .hero(w.to_string())
                        .line("Public memo", if memo.is_empty() { "(none)" } else { memo })
                        .line("Network fee", fee().format_display())
                        .warn("This can't be undone. Nobody, not you and not the network, can bring burned money back.")
                        .warn("The amount, memo and your address are public: anyone with the receipt can check them."),
                );
                st.burn_understood = false;
            }
            if let Some(r) = &t.latest_burn {
                copy_row(ui, pal, "Your receipt:", r);
            }
        };
        let lookup = &mut st.burn_lookup;
        let mut check = |ui: &mut egui::Ui| {
            ui.label(RichText::new("Check a receipt").strong());
            field(
                ui,
                "Paste an xcrburn1_ receipt or a burn ID",
                lookup,
                "xcrburn1_…",
            );
            let ok = !lookup.trim().is_empty();
            if primary_button(ui, pal, "Check it", ok).clicked() {
                let _ = cmd_tx.send(UserCommand::Together(TogetherCommand::CheckBurn {
                    text: lookup.trim().to_owned(),
                }));
            }
            match &t.burn_check {
                Some(Ok(c)) => {
                    let col = if c.on_chain { pal.green } else { pal.red };
                    ui.add(egui::Label::new(RichText::new(c.summary()).color(col)).wrap());
                }
                Some(Err(e)) => {
                    ui.add(egui::Label::new(RichText::new(e).color(pal.red)).wrap());
                }
                None => {}
            }
        };
        if ui.available_width() >= 640.0 {
            ui.columns(2, |cols| {
                burn(&mut cols[0]);
                check(&mut cols[1]);
            });
        } else {
            burn(ui);
            ui.separator();
            check(ui);
        }
        if !t.burns.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new("Your burn receipts").strong());
            for r in t.burns.iter().take(20) {
                let what = match r.asset_id {
                    None => Amount::from_bits(r.amount).format_display(),
                    Some(a) => format!("{} units of {}", r.amount, short_id(&a)),
                };
                let memo = if r.memo.is_empty() {
                    String::new()
                } else {
                    format!(" · “{}”", r.memo)
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{what}{memo}")).small());
                    if ui.small_button("Receipt").clicked() {
                        ui.ctx().copy_text(r.to_uri());
                    }
                });
            }
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Polls (only where the network's rules allow them)
// ---------------------------------------------------------------------------------------------

fn polls_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut TogetherUi,
    pal: &ThemePalette,
    now: u64,
) {
    let t = &snap.together;
    kit::card(ui, &kit::theme(pal), "Polls (practice network)", |ui| {
        pal.well_frame(10, 6).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(RichText::new(POLLS_CHANGE_NO_RULE).strong().color(pal.gold))
                    .wrap(),
            );
            ui.hyperlink_to("How upgrades really happen →", UPGRADES_DOC_URL);
        });
        ui.add_space(6.0);

        let mut make = |ui: &mut egui::Ui| {
            ui.label(RichText::new("Ask a question").strong());
            field(
                ui,
                "Question",
                &mut st.poll_title,
                "e.g. Keep the hall open on Sundays?",
            );
            ui.horizontal(|ui| {
                ui.label("About:");
                egui::ComboBox::from_id_salt("poll_topic")
                    .selected_text(POLL_TOPICS[st.poll_topic.min(POLL_TOPICS.len() - 1)].1)
                    .show_ui(ui, |ui| {
                        for (i, (_, label)) in POLL_TOPICS.iter().enumerate() {
                            ui.selectable_value(&mut st.poll_topic, i, *label);
                        }
                    });
            });
            if st.poll_topic != 0 {
                ui.horizontal(|ui| {
                    ui.label("Suggested value:");
                    ui.add(
                        egui::TextEdit::singleline(&mut st.poll_value)
                            .margin(egui::Margin::symmetric(8, 6))
                            .desired_width(100.0),
                    );
                });
            }
            ui.horizontal(|ui| {
                ui.label("Open for");
                days_picker(ui, "poll_days", &mut st.poll_days, &[1, 3, 7, 14, 30]);
            });
            let title = st.poll_title.trim();
            let value = if st.poll_topic == 0 {
                Some(0)
            } else {
                st.poll_value.trim().parse::<u64>().ok()
            };
            let (key, label) = POLL_TOPICS[st.poll_topic.min(POLL_TOPICS.len() - 1)];
            let check =
                value.map(|v| xcr_sdk::polls_and_deposit_filter::check_poll_parameter(key, v));
            let missing = if title.is_empty() {
                Some(String::from("Write a question"))
            } else if title.len() > MAX_TITLE_BYTES {
                Some(String::from("Shorten the question"))
            } else {
                match check {
                    None => Some(String::from("Enter a whole number")),
                    Some(Err(e)) => Some(e.to_owned()),
                    Some(Ok(())) => None,
                }
            };
            if missing.is_some() && title.len() <= MAX_TITLE_BYTES && !title.is_empty() {
                ui.label(
                    RichText::new(missing.clone().unwrap_or_default())
                        .small()
                        .color(pal.red),
                );
            }
            if primary_button(ui, pal, "Open the poll", missing.is_none()).clicked()
                && let Some(v) = value
            {
                let cmd = UserCommand::Together(TogetherCommand::CreatePoll {
                    title: title.to_owned(),
                    topic: key.to_owned(),
                    value: v,
                    days: st.poll_days,
                });
                let mut r = Review::new("You're opening a poll", "Open the poll", cmd)
                    .line("Question", title)
                    .line("About", label);
                if st.poll_topic != 0 {
                    r = r.line("Suggested value", v.to_string());
                }
                review::request(
                    ui.ctx(),
                    r.line("Closes", format!("in {} days", st.poll_days))
                        .line("Network fee", fee().format_display())
                        .warn(POLLS_CHANGE_NO_RULE),
                );
            }
        };
        let delegate = &mut st.poll_delegate;
        let mut deleg = |ui: &mut egui::Ui| {
            ui.label(RichText::new("Let someone vote for you").strong());
            field(ui, "Their @handle or address", delegate, "@name");
            let ok = !delegate.trim().is_empty();
            if primary_button(ui, pal, "Choose them", ok).clicked() {
                let d = delegate.trim().to_owned();
                let cmd = UserCommand::Together(TogetherCommand::DelegatePolls {
                    delegate: d.clone(),
                });
                review::request(
                    ui.ctx(),
                    who(
                        Review::new("You're choosing who votes for you", "Let them vote", cmd),
                        "Votes for you",
                        &d,
                    )
                    .line("Network fee", "None")
                    .warn("They can vote in polls for you until you choose someone else. They can't touch your money.")
                    .warn(POLLS_CHANGE_NO_RULE),
                );
            }
            ui.label(
                RichText::new(format!("{} wallets have chosen someone.", t.poll_delegates))
                    .small()
                    .color(pal.muted),
            );
        };
        if ui.available_width() >= 640.0 {
            ui.columns(2, |cols| {
                make(&mut cols[0]);
                deleg(&mut cols[1]);
            });
        } else {
            make(ui);
            ui.separator();
            deleg(ui);
        }

        if t.polls.is_empty() {
            ui.label(RichText::new("No polls yet.").small().color(pal.muted));
        }
        for p in t.polls.iter().take(30) {
            poll_row(ui, p, pal, now);
        }
    });
}

fn poll_row(ui: &mut egui::Ui, p: &PollView, pal: &ThemePalette, now: u64) {
    pal.well_frame(10, 6).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&p.title).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let txt = if p.is_open(now) {
                    format!("Closes {}", when(p.deadline_unix, now))
                } else {
                    String::from("Closed")
                };
                ui.label(RichText::new(txt).small().color(pal.muted));
            });
        });
        let about = if p.topic == "public_goods_signal" {
            String::from(poll_topic_label(&p.topic))
        } else {
            format!("{}: {}", poll_topic_label(&p.topic), p.value)
        };
        ui.label(RichText::new(about).small().color(pal.muted));
        let total = p.yes.saturating_add(p.no).saturating_add(p.abstain).max(1);
        let pct = |v: u64| (v as f64 * 100.0 / total as f64).round() as u64;
        ui.horizontal(|ui| {
            for (label, v, col) in [
                ("Yes", p.yes, pal.green),
                ("No", p.no, pal.red),
                ("Abstain", p.abstain, pal.muted),
            ] {
                ui.label(
                    RichText::new(format!(
                        "{label} {}% ({})",
                        pct(v),
                        Amount::from_bits(v).format_display()
                    ))
                    .small()
                    .color(col),
                );
            }
            if p.is_open(now) {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    for choice in [PollChoice::Abstain, PollChoice::No, PollChoice::Yes] {
                        if ui.button(choice.label()).clicked() {
                            let cmd = UserCommand::Together(TogetherCommand::VotePoll {
                                id: p.id,
                                choice,
                            });
                            review::request(
                                ui.ctx(),
                                Review::new(
                                    "You're voting in a poll",
                                    format!("Vote {}", choice.label()),
                                    cmd,
                                )
                                .line("Poll", p.title.clone())
                                .line("Your vote", choice.label())
                                .line("Counts as", "your XCR balance")
                                .line("Network fee", "None")
                                .warn(POLLS_CHANGE_NO_RULE),
                            );
                        }
                    }
                });
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::UiSnapshot;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_cli::community::{CommunitySnapshot, HeldPaymentRecord, HeldStatus};

    #[test]
    fn when_reads_naturally() {
        assert_eq!(when(1_000 + 86_400 * 3, 1_000), "in 3 days");
        assert_eq!(when(1_000 + 3 * 3_600, 1_000), "in 3 hours");
        assert_eq!(when(1_000, 1_000 + 2 * 86_400), "2 days ago");
        assert_eq!(when(1_030, 1_000), "in a minute");
    }

    pub(super) fn sample_snapshot(polls_allowed: bool) -> UiSnapshot {
        let now = now();
        UiSnapshot {
            together: CommunitySnapshot {
                loaded: true,
                polls_allowed,
                pledges: vec![GroupPledgeView {
                    id: Hash32([5; 32]),
                    title: "New roof".into(),
                    pledged: Amount::from_credits(40).unwrap(),
                    goal: Amount::from_credits(100).unwrap(),
                    deadline_unix: now + 86_400,
                    outcome: PledgeOutcome::Open,
                }],
                polls: vec![PollView {
                    id: Hash32([6; 32]),
                    title: "Sunday hours?".into(),
                    topic: "public_goods_signal".into(),
                    value: 0,
                    yes: 3,
                    no: 1,
                    abstain: 0,
                    deadline_unix: now + 3_600,
                }],
                held: vec![HeldPaymentView {
                    record: HeldPaymentRecord {
                        claim_id: Hash32([7; 32]),
                        recipient: xcr_types::Address::from_bytes([8; 32]),
                        amount: Amount::from_credits(2).unwrap(),
                        expiry_unix: now - 10,
                    },
                    status: HeldStatus::Waiting,
                }],
                ..Default::default()
            },
            ..UiSnapshot::default()
        }
    }

    fn harness(snap: UiSnapshot, tx: mpsc::Sender<UserCommand>) -> Harness<'static> {
        harness_with(snap, tx, TogetherUi::default())
    }

    fn harness_with(
        snap: UiSnapshot,
        tx: mpsc::Sender<UserCommand>,
        st: TogetherUi,
    ) -> Harness<'static> {
        let pal = xcr_ui::Palette::light();
        let mut st = TogetherUi {
            // Already refreshed, so the test sees only what the user does.
            last_refresh: Some((Instant::now(), snap.active_mode)),
            ..st
        };
        let mut h = Harness::builder()
            .with_size(egui::vec2(1100.0, 2200.0))
            .build(move |ctx| {
                if !crate::kit::fonts_ready(ctx) {
                    return;
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    crate::shell::with_cx(&snap, &tx, |cx| render(ui, cx, &mut st));
                });
                review::show(ctx, &pal, &tx);
            });
        crate::theme_qr::install_fonts(&h.ctx);
        h.run();
        h
    }

    #[test]
    fn polls_appear_only_where_the_rules_allow_them() {
        let (tx, _rx) = mpsc::channel();
        let h = harness(sample_snapshot(false), tx);
        assert!(h.query_by_label("Sunday hours?").is_none());
        assert!(h.query_by_label_contains("changes no rule").is_none());
        let (tx, _rx) = mpsc::channel();
        let h = harness(sample_snapshot(true), tx);
        assert!(h.query_by_label("Sunday hours?").is_some());
        assert!(h.query_by_label(POLLS_CHANGE_NO_RULE).is_some());
        assert!(h.query_by_label("How upgrades really happen →").is_some());
    }

    #[test]
    fn taking_back_goes_through_the_review_and_sends_once() {
        let (tx, rx) = mpsc::channel();
        let mut h = harness(sample_snapshot(false), tx);
        h.get_by_label("Take back").click();
        h.run();
        assert!(
            rx.try_recv().is_err(),
            "sent before the review was confirmed"
        );
        h.get_by_label("Take back 2.00 XCR").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::Together(TogetherCommand::TakeBack { .. }))
        ));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn burning_needs_the_box_ticked_then_the_review() {
        let (tx, rx) = mpsc::channel();
        let st = TogetherUi {
            burn_amount: String::from("3"),
            ..TogetherUi::default()
        };
        let mut h = harness_with(sample_snapshot(false), tx, st);
        // Not ticked yet: the button only says what's missing.
        h.get_by_label("Tick the box to continue").click();
        h.run();
        assert!(h.query_by_label("Burn 3.00 XCR forever").is_none());
        h.get_by_label("I understand this destroys it for good. Nobody can bring it back.")
            .click();
        h.run();
        h.get_by_label("Burn 3.00 XCR forever").click();
        h.run();
        assert!(rx.try_recv().is_err(), "burned without the review");
        assert!(
            h.query_all_by_label_contains("can't be undone")
                .next()
                .is_some()
        );
        // The dialog's confirm button has the same label; it's the last one.
        let buttons: Vec<_> = h.query_all_by_label("Burn 3.00 XCR forever").collect();
        buttons.last().unwrap().click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::Together(TogetherCommand::Burn {
                token: None,
                ..
            }))
        ));
    }
}

#[cfg(test)]
mod render_tests {
    use super::*;
    use egui_kittest::Harness;

    #[test]
    #[ignore = "renders with the GPU; run with --ignored"]
    fn render_together_tab() {
        let snap = super::tests::sample_snapshot(true);
        let (tx, _rx) = mpsc::channel();
        let mut st = TogetherUi {
            last_refresh: Some((Instant::now(), snap.active_mode)),
            ..TogetherUi::default()
        };
        let mut h = Harness::builder()
            .with_size(egui::vec2(1000.0, 2100.0))
            .build(move |ctx| {
                if !crate::kit::fonts_ready(ctx) {
                    return;
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    crate::shell::with_cx(&snap, &tx, |cx| render(ui, cx, &mut st));
                });
            });
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        h.run();
        let dir = std::env::var("XCR_SCREENS_DIR").unwrap_or_else(|_| "target/screens".into());
        std::fs::create_dir_all(&dir).unwrap();
        h.render()
            .expect("render")
            .save(std::path::Path::new(&dir).join("desktop-together.png"))
            .unwrap();
    }
}
