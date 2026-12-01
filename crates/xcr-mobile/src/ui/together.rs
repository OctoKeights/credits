//! Together: hold a payment for someone, pool money towards a goal, burn with a public
//! receipt, and (on networks whose rules allow them, never mainnet) advisory polls.
//!
//! Everything that signs goes through the review sheet (`docs/DESIGN.md`).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egui::{RichText, Ui};
use xcr_cli::community::{
    GroupPledgeView, HeldStatus, MAX_TITLE_BYTES, POLL_TOPICS, POLLS_CHANGE_NO_RULE, PledgeOutcome,
    PollChoice, UPGRADES_DOC_URL, parse_id, poll_topic_label,
};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use super::Review;
use super::theme::{CAPTION, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Leading, Tone};
use crate::core::controller::together::{MAX_DAYS, TogetherCommand};
use crate::core::{Command, Controller, Network, Snapshot};

const REFRESH_EVERY: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Section {
    #[default]
    Held,
    Pledges,
    Burn,
    Polls,
}

/// Which field a Paste button fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    Claim,
    HeldTo,
    PledgeFor,
    JoinId,
    Lookup,
    Delegate,
}

pub struct State {
    section: Section,
    held_to: String,
    held_amount: String,
    held_days: u32,
    claim: String,
    pledge_title: String,
    pledge_for: String,
    pledge_goal: String,
    pledge_days: u32,
    join_id: String,
    join_amount: String,
    burn_token: Option<(Hash32, String)>,
    burn_amount: String,
    burn_memo: String,
    burn_understood: bool,
    lookup: String,
    poll_title: String,
    poll_topic: usize,
    poll_value: String,
    poll_days: u32,
    delegate: String,
    last_refresh: Option<(Instant, Network)>,
    /// A Paste button was tapped; the runner fetches the clipboard for this field.
    pub paste: Option<PasteField>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Held,
            held_to: String::new(),
            held_amount: String::new(),
            held_days: 7,
            claim: String::new(),
            pledge_title: String::new(),
            pledge_for: String::new(),
            pledge_goal: String::new(),
            pledge_days: 30,
            join_id: String::new(),
            join_amount: String::new(),
            burn_token: None,
            burn_amount: String::new(),
            burn_memo: String::new(),
            burn_understood: false,
            lookup: String::new(),
            poll_title: String::new(),
            poll_topic: 0,
            poll_value: String::from("0"),
            poll_days: 7,
            delegate: String::new(),
            last_refresh: None,
            paste: None,
        }
    }
}

impl State {
    pub fn open(&mut self, section: Section) {
        self.section = section;
    }

    pub fn deliver_paste(&mut self, f: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match f {
            PasteField::Claim => self.claim = t,
            PasteField::HeldTo => self.held_to = t,
            PasteField::PledgeFor => self.pledge_for = t,
            PasteField::JoinId => self.join_id = t,
            PasteField::Lookup => self.lookup = t,
            PasteField::Delegate => self.delegate = t,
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
fn when(unix: u64, now: u64) -> String {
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

/// A full address in groups of four; anything else (an @handle) on one line.
fn who(r: Review, label: &str, text: &str) -> Review {
    let t = text.trim();
    let hex = t.strip_prefix("xcr1_").unwrap_or(t);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        r.address(label, format!("xcr1_{hex}"))
    } else {
        r.line(label, t)
    }
}

fn days_chip(ui: &mut Ui, pal: &Palette, id: &str, days: &mut u32, choices: &[u32]) {
    let labels: Vec<String> = choices.iter().map(|d| format!("{d} days")).collect();
    if let Some(i) = widgets::chip_picker(ui, pal, id, &format!("{days} days"), &labels) {
        *days = choices[i];
    }
}

fn paste_field(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    text: &mut String,
    hint: &str,
    field: PasteField,
    paste: &mut Option<PasteField>,
) {
    if widgets::field_with_action(ui, pal, label, text, hint, Some("Paste")).1 {
        *paste = Some(field);
    }
}

fn copy_line(ui: &mut Ui, pal: &Palette, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(SUBHEAD).color(pal.text_muted));
        if widgets::pill(ui, pal, "Copy").clicked() {
            ui.ctx().copy_text(value.to_owned());
        }
    });
    ui.label(
        RichText::new(value)
            .size(CAPTION)
            .monospace()
            .color(pal.warning),
    );
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let due = st
        .last_refresh
        .is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != snap.network);
    if due {
        st.last_refresh = Some((Instant::now(), snap.network));
        ctrl.send(Command::Together(TogetherCommand::Refresh));
    }
    ui.ctx().request_repaint_after(REFRESH_EVERY);
    let t = &snap.together;
    // Polls exist only where the network's rules accept them. Mainnet never does.
    if !t.polls_allowed && st.section == Section::Polls {
        st.section = Section::Held;
    }
    let mut sections = vec![
        (Section::Held, "Held"),
        (Section::Pledges, "Pledges"),
        (Section::Burn, "Burn"),
    ];
    if t.polls_allowed {
        sections.push((Section::Polls, "Polls"));
    }
    widgets::segmented(ui, pal, &mut st.section, &sections);
    if let Some(e) = &t.error {
        widgets::error(ui, pal, &format!("Couldn't refresh everything: {e}"));
    }
    let now = now();
    match st.section {
        Section::Held => held(ui, pal, snap, ctrl, st, now),
        Section::Pledges => pledges(ui, pal, snap, st, now),
        Section::Burn => burn(ui, pal, snap, ctrl, st),
        Section::Polls => polls(ui, pal, snap, st, now),
    }
}

// ---------------------------------------------------------------------------------------------
// Held payments
// ---------------------------------------------------------------------------------------------

fn held(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Pay someone who may not have a wallet yet. They collect it with a claim ID you send them. If they don't by the deadline, you take it back.",
    );

    widgets::group_header(ui, pal, "Claim one sent to you");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Claim ID or drop link",
            &mut st.claim,
            "64 characters or xcrdrop1_…",
            PasteField::Claim,
            &mut st.paste,
        );
        let c = st.claim.trim();
        let ok = c.len() == 64 || c.starts_with("xcrdrop1_");
        if widgets::success(
            ui,
            pal,
            if ok {
                "Claim it"
            } else {
                "Paste what they sent"
            },
            ok,
        )
        .clicked()
        {
            ctrl.send(Command::Together(TogetherCommand::Claim(c.to_owned())));
            st.claim.clear();
        }
        widgets::note(
            ui,
            pal,
            "Claiming is free, and works even if this wallet is brand new.",
        );
    });

    widgets::group_header(ui, pal, "Hold a payment");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Their full address or @handle",
            &mut st.held_to,
            "xcr1_… or @name",
            PasteField::HeldTo,
            &mut st.paste,
        );
        widgets::amount(ui, pal, "Amount", &mut st.held_amount, "XCR", None);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Claimable for").size(SUBHEAD).color(pal.text_muted));
            days_chip(ui, pal, "held_days", &mut st.held_days, &[1, 3, 7, 30, MAX_DAYS]);
        });
        let amount = parse_decimal_xcr(st.held_amount.trim()).filter(|a| !a.is_zero());
        let missing = if st.held_to.trim().is_empty() {
            Some("Enter who it's for".to_owned())
        } else if amount.is_none() {
            Some("Enter an amount".to_owned())
        } else {
            None
        };
        let label = missing
            .clone()
            .unwrap_or_else(|| format!("Hold {}", amount.unwrap_or(Amount::ZERO).format_display()));
        if widgets::primary(ui, pal, &label, missing.is_none()).clicked()
            && let Some(a) = amount
        {
            let cmd = Command::Together(TogetherCommand::CreateHeld {
                recipient: st.held_to.trim().to_owned(),
                amount: a,
                days: st.held_days,
            });
            let r = Review::new("You're holding a payment", format!("Hold {}", a.format_display()), cmd)
                .hero(format!("−{}", a.format_display()));
            review = Some(
                who(r, "For", &st.held_to)
                    .line("They can claim it", format!("for {} days", st.held_days))
                    .line("If they don't", "you can take it back")
                    .line("Network fee", fee().format_display())
                    .warn("Only they can claim it, with the claim ID. Send it to them yourself once it's made.")
                    .warn("Check the address carefully: a payment held for the wrong address only comes back after the deadline."),
            );
        }
        if let Some(id) = snap.together.latest_held {
            copy_line(ui, pal, "Claim ID to send them", &id.to_hex());
        }
    });

    if !snap.together.held.is_empty() {
        widgets::group_header(ui, pal, "Your held payments");
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            for (i, h) in snap.together.held.iter().take(20).enumerate() {
                if i > 0 {
                    widgets::row_divider(ui, pal, 52.0);
                }
                let r = &h.record;
                use xcr_ui::{Icon as I, StatusChip as C, Tone as T};
                let chip = match h.status {
                    HeldStatus::Claimed => C::new(T::Success, I::Confirmed, "Claimed"),
                    HeldStatus::Reclaimed => C::new(T::Neutral, I::Undo, "Taken back"),
                    _ if h.can_take_back(now) => {
                        C::new(T::Warning, I::Warning, "Expired · tap to take back")
                    }
                    HeldStatus::Waiting => {
                        C::expires(format!("Expires {}", when(r.expiry_unix, now)))
                    }
                    HeldStatus::Unknown => C::new(T::Neutral, I::Info, h.status.label()),
                };
                let row = widgets::status_row(
                    ui,
                    pal,
                    Leading::Icon(xcr_ui::Icon::Held, xcr_ui::Tone::Info),
                    &format!("For {}", r.recipient.short_hex()),
                    "",
                    &snap.show(r.amount),
                    chip,
                );
                if row.clicked() {
                    if h.can_take_back(now) {
                        let cmd = Command::Together(TogetherCommand::TakeBack(r.claim_id));
                        review = Some(
                            Review::new(
                                "You're taking back a held payment",
                                format!("Take back {}", r.amount.format_display()),
                                cmd,
                            )
                            .hero(format!("+{}", r.amount.format_display()))
                            .line("It was for", r.recipient.short_hex())
                            .line("It expired", when(r.expiry_unix, now))
                            .line("Network fee", "None"),
                        );
                    } else if h.status == HeldStatus::Waiting {
                        ui.ctx().copy_text(r.claim_id.to_hex());
                    }
                }
            }
        });
        widgets::note(
            ui,
            pal,
            "Tap one that's waiting to copy its claim ID again.",
        );
    }
    review
}

// ---------------------------------------------------------------------------------------------
// Group pledges
// ---------------------------------------------------------------------------------------------

fn pledges(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    let t = &snap.together;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Pool money towards a goal. It pays out only if the goal is reached by the deadline; otherwise everyone gets their money back. Nobody can stop it or send it anywhere else.",
    );

    widgets::group_header(ui, pal, "Back a pledge");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Pledge ID",
            &mut st.join_id,
            "64 characters, or tap one below",
            PasteField::JoinId,
            &mut st.paste,
        );
        let known = parse_id(&st.join_id, "id")
            .ok()
            .and_then(|id| t.pledges.iter().find(|p| p.id == id));
        if let Some(p) = known {
            widgets::kv(ui, pal, &p.title, format!("{} of {}", p.pledged.format_display(), p.goal.format_display()));
        }
        widgets::amount(ui, pal, "Amount", &mut st.join_amount, "XCR", None);
        let amount = parse_decimal_xcr(st.join_amount.trim()).filter(|a| !a.is_zero());
        let id = parse_id(&st.join_id, "id").ok();
        let open = known.is_none_or(|p| p.outcome == PledgeOutcome::Open);
        let missing = if id.is_none() {
            Some("Enter a pledge ID")
        } else if !open {
            Some("This pledge has closed")
        } else if amount.is_none() {
            Some("Enter an amount")
        } else {
            None
        };
        if widgets::primary(ui, pal, missing.unwrap_or("Pledge"), missing.is_none()).clicked()
            && let (Some(a), Some(id)) = (amount, id)
        {
            let cmd = Command::Together(TogetherCommand::JoinPledge { id, amount: a });
            let mut r = Review::new(
                "You're backing a group pledge",
                format!("Pledge {}", a.format_display()),
                cmd,
            )
            .hero(format!("−{}", a.format_display()));
            r = match known {
                Some(p) => r
                    .line("Pledge", p.title.clone())
                    .line("So far", format!("{} of {}", p.pledged.format_display(), p.goal.format_display()))
                    .line("Deadline", when(p.deadline_unix, now)),
                None => r.line("Pledge ID", st.join_id.trim().to_owned()),
            };
            review = Some(
                r.line("Network fee", fee().format_display())
                    .warn("Your money is held until the pledge closes: it goes to the receiver if the goal is reached, or comes back to you if not. You can't take it out early."),
            );
        }
    });

    widgets::group_header(ui, pal, "Start a pledge");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::field(ui, pal, "What it's for", &mut st.pledge_title, "e.g. New roof for the hall");
        paste_field(
            ui,
            pal,
            "Who receives it",
            &mut st.pledge_for,
            "@name or a registered address",
            PasteField::PledgeFor,
            &mut st.paste,
        );
        widgets::amount(ui, pal, "Goal", &mut st.pledge_goal, "XCR", None);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Deadline").size(SUBHEAD).color(pal.text_muted));
            days_chip(ui, pal, "pledge_days", &mut st.pledge_days, &[7, 14, 30, 60, MAX_DAYS]);
        });
        let title = st.pledge_title.trim().to_owned();
        let goal = parse_decimal_xcr(st.pledge_goal.trim()).filter(|a| !a.is_zero());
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
        if widgets::primary(ui, pal, missing.unwrap_or("Open the pledge"), missing.is_none())
            .clicked()
            && let Some(g) = goal
        {
            let cmd = Command::Together(TogetherCommand::CreatePledge {
                beneficiary: st.pledge_for.trim().to_owned(),
                title: title.clone(),
                goal: g,
                days: st.pledge_days,
            });
            let r = Review::new("You're opening a group pledge", "Open the pledge", cmd)
                .hero(format!("Goal {}", g.format_display()))
                .line("For", title);
            review = Some(
                who(r, "Pays", &st.pledge_for)
                    .line("Deadline", format!("in {} days", st.pledge_days))
                    .line("Cost to open", "Free")
                    .warn("If the goal is reached, everything pledged goes to the receiver. If not, every backer gets their money back. Once open, it can't be changed or cancelled."),
            );
        }
        if let Some(id) = t.latest_pledge {
            copy_line(ui, pal, "Share this ID with backers", &id.to_hex());
        }
    });

    widgets::group_header(ui, pal, "Pledges on this network");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if t.pledges.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Together,
                if t.loaded {
                    "No pledges yet"
                } else {
                    "Loading…"
                },
                "Group pledges anyone opens on this network show up here.",
            );
        }
        for (i, p) in t.pledges.iter().take(30).enumerate() {
            if i > 0 {
                ui.separator();
            }
            if let Some(r) = pledge_row(ui, pal, snap, p, st, now) {
                review = Some(r);
            }
        }
    });
    review
}

fn pledge_row(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    p: &GroupPledgeView,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(&p.title).strong().color(pal.text));
        if snap.together.is_mine(&p.id) {
            ui.label(RichText::new("yours").size(CAPTION).color(pal.primary));
        }
    });
    ui.add(
        egui::ProgressBar::new(p.progress())
            .desired_height(8.0)
            .fill(if p.pledged >= p.goal {
                pal.success
            } else {
                pal.primary
            }),
    );
    let status = match p.outcome {
        PledgeOutcome::Open if now >= p.deadline_unix => String::from("Deadline passed"),
        PledgeOutcome::Open => format!("Ends {}", when(p.deadline_unix, now)),
        o => o.label().to_owned(),
    };
    ui.label(
        RichText::new(format!(
            "{} of {} · {status}",
            snap.show(p.pledged),
            p.goal.format_display()
        ))
        .size(SUBHEAD)
        .color(pal.text_muted),
    );
    ui.horizontal_wrapped(|ui| {
        if p.outcome == PledgeOutcome::Open && widgets::pill(ui, pal, "Back this").clicked() {
            st.join_id = p.id.to_hex();
        }
        if widgets::pill(ui, pal, "Copy ID").clicked() {
            ui.ctx().copy_text(p.id.to_hex());
        }
        if p.can_close(now) && widgets::pill(ui, pal, "Close it").clicked() {
            let cmd = Command::Together(TogetherCommand::ClosePledge(p.id));
            review = Some(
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
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Burn receipts
// ---------------------------------------------------------------------------------------------

fn burn(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    let t = &snap.together;
    widgets::callout(
        ui,
        pal,
        Tone::Danger,
        "Burning destroys XCR or some of a token's supply for good. You get a receipt anyone can check against the chain.",
    );

    widgets::group_header(ui, pal, "Burn");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let held: Vec<_> = snap
            .market
            .assets
            .iter()
            .filter(|a| a.owner_balance > 0)
            .collect();
        let mut names = vec![String::from("XCR")];
        names.extend(held.iter().map(|a| a.ticker.clone()));
        let current = st
            .burn_token
            .as_ref()
            .map_or_else(|| String::from("XCR"), |(_, t)| t.clone());
        ui.horizontal(|ui| {
            ui.label(RichText::new("What").size(SUBHEAD).color(pal.text_muted));
            if let Some(i) = widgets::chip_picker(ui, pal, "burn_what", &current, &names) {
                st.burn_token = (i > 0).then(|| (held[i - 1].asset_id, held[i - 1].ticker.clone()));
            }
        });
        let unit = st
            .burn_token
            .as_ref()
            .map_or_else(|| String::from("XCR"), |(_, t)| t.clone());
        widgets::amount(ui, pal, "Amount", &mut st.burn_amount, &unit, None);
        widgets::field(
            ui,
            pal,
            &format!("Public memo (up to {MAX_TITLE_BYTES} characters)"),
            &mut st.burn_memo,
            "e.g. Retiring the unsold tickets",
        );
        ui.horizontal(|ui| {
            widgets::switch(ui, pal, &mut st.burn_understood, "I understand this destroys it for good");
            ui.add(
                egui::Label::new(
                    RichText::new("I understand this destroys it for good.")
                        .size(SUBHEAD)
                        .color(pal.text),
                )
                .wrap(),
            );
        });
        let amount = match &st.burn_token {
            None => parse_decimal_xcr(st.burn_amount.trim())
                .filter(|a| !a.is_zero())
                .map(|a| a.bits()),
            Some(_) => st
                .burn_amount
                .trim()
                .replace(',', "")
                .parse::<u64>()
                .ok()
                .filter(|u| *u > 0),
        };
        let what = amount.map(|a| match &st.burn_token {
            None => Amount::from_bits(a).format_display(),
            Some((_, tk)) => format!("{a} {tk}"),
        });
        let missing = if amount.is_none() {
            Some(String::from("Enter an amount"))
        } else if st.burn_memo.trim().len() > MAX_TITLE_BYTES {
            Some(String::from("Shorten the memo"))
        } else if !st.burn_understood {
            Some(String::from("Turn on the switch to continue"))
        } else {
            None
        };
        let label = missing
            .clone()
            .unwrap_or_else(|| format!("Burn {} forever", what.clone().unwrap_or_default()));
        if widgets::danger(ui, pal, &label, missing.is_none()).clicked()
            && let (Some(a), Some(w)) = (amount, what)
        {
            let memo = st.burn_memo.trim().to_owned();
            let cmd = Command::Together(TogetherCommand::Burn {
                token: st.burn_token.clone(),
                amount: a,
                memo: memo.clone(),
            });
            review = Some(
                Review::new("You're destroying this for good", format!("Burn {w} forever"), cmd)
                    .hero(w.clone())
                    .line("Public memo", if memo.is_empty() { String::from("(none)") } else { memo })
                    .line("Network fee", fee().format_display())
                    .warn("This can't be undone. Nobody, not you and not the network, can bring burned money back.")
                    .warn("The amount, memo and your address are public: anyone with the receipt can check them."),
            );
            st.burn_understood = false;
        }
        if let Some(r) = &t.latest_burn {
            copy_line(ui, pal, "Your receipt", r);
        }
    });

    widgets::group_header(ui, pal, "Check a receipt");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Receipt or burn ID",
            &mut st.lookup,
            "xcrburn1_…",
            PasteField::Lookup,
            &mut st.paste,
        );
        let ok = !st.lookup.trim().is_empty();
        if widgets::primary(ui, pal, "Check it", ok).clicked() {
            ctrl.send(Command::Together(TogetherCommand::CheckBurn(
                st.lookup.trim().to_owned(),
            )));
        }
        match &t.burn_check {
            Some(Ok(c)) if c.on_chain => widgets::ok_line(ui, pal, &c.summary()),
            Some(Ok(c)) => widgets::error(ui, pal, &c.summary()),
            Some(Err(e)) => widgets::error(ui, pal, e),
            None => {}
        }
    });

    if !t.burns.is_empty() {
        widgets::group_header(ui, pal, "Your burn receipts");
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            for (i, r) in t.burns.iter().take(20).enumerate() {
                if i > 0 {
                    widgets::row_divider(ui, pal, 52.0);
                }
                let what = match r.asset_id {
                    None => Amount::from_bits(r.amount).format_display(),
                    Some(_) => format!("{} token units", r.amount),
                };
                if widgets::list_row(
                    ui,
                    pal,
                    Leading::Icon(xcr_ui::Icon::Receipt, xcr_ui::Tone::Danger),
                    &what,
                    if r.memo.is_empty() {
                        "No memo"
                    } else {
                        &r.memo
                    },
                    "Copy",
                    None,
                )
                .clicked()
                {
                    ui.ctx().copy_text(r.to_uri());
                }
            }
        });
    }
    review
}

// ---------------------------------------------------------------------------------------------
// Polls (only where the network's rules allow them)
// ---------------------------------------------------------------------------------------------

fn polls(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State, now: u64) -> Option<Review> {
    let mut review = None;
    let t = &snap.together;
    widgets::callout(ui, pal, Tone::Warning, POLLS_CHANGE_NO_RULE);
    ui.horizontal(|ui| {
        ui.hyperlink_to("How upgrades really happen", UPGRADES_DOC_URL);
        if widgets::pill(ui, pal, "Copy link").clicked() {
            ui.ctx().copy_text(UPGRADES_DOC_URL.to_owned());
        }
    });

    widgets::group_header(ui, pal, "Polls");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if t.polls.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Poll,
                "No polls yet",
                "Ask a question below.",
            );
        }
        for (i, p) in t.polls.iter().take(30).enumerate() {
            if i > 0 {
                ui.separator();
            }
            ui.label(RichText::new(&p.title).strong().color(pal.text));
            let about = if p.topic == "public_goods_signal" {
                poll_topic_label(&p.topic).to_owned()
            } else {
                format!("{}: {}", poll_topic_label(&p.topic), p.value)
            };
            let closes = if p.is_open(now) {
                format!("Closes {}", when(p.deadline_unix, now))
            } else {
                String::from("Closed")
            };
            ui.label(
                RichText::new(format!("{about} · {closes}"))
                    .size(SUBHEAD)
                    .color(pal.text_muted),
            );
            let total = p.yes.saturating_add(p.no).saturating_add(p.abstain).max(1);
            let pct = |v: u64| (v as f64 * 100.0 / total as f64).round() as u64;
            ui.label(
                RichText::new(format!(
                    "Yes {}% · No {}% · Abstain {}%",
                    pct(p.yes),
                    pct(p.no),
                    pct(p.abstain)
                ))
                .size(SUBHEAD)
                .color(pal.text),
            );
            if p.is_open(now) {
                ui.horizontal(|ui| {
                    for choice in [PollChoice::Yes, PollChoice::No, PollChoice::Abstain] {
                        if widgets::pill(ui, pal, choice.label()).clicked() {
                            let cmd = Command::Together(TogetherCommand::Vote { id: p.id, choice });
                            review = Some(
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
        }
    });

    widgets::group_header(ui, pal, "Ask a question");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::field(
            ui,
            pal,
            "Question",
            &mut st.poll_title,
            "e.g. Keep the hall open on Sundays?",
        );
        let labels: Vec<String> = POLL_TOPICS.iter().map(|(_, l)| (*l).to_owned()).collect();
        let topic = st.poll_topic.min(POLL_TOPICS.len() - 1);
        ui.horizontal(|ui| {
            ui.label(RichText::new("About").size(SUBHEAD).color(pal.text_muted));
            if let Some(i) =
                widgets::chip_picker(ui, pal, "poll_topic", POLL_TOPICS[topic].1, &labels)
            {
                st.poll_topic = i;
            }
        });
        if topic != 0 {
            widgets::field(
                ui,
                pal,
                "Suggested value",
                &mut st.poll_value,
                "a whole number",
            );
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Open for")
                    .size(SUBHEAD)
                    .color(pal.text_muted),
            );
            days_chip(ui, pal, "poll_days", &mut st.poll_days, &[1, 3, 7, 14, 30]);
        });
        let title = st.poll_title.trim().to_owned();
        let value = if topic == 0 {
            Some(0)
        } else {
            st.poll_value.trim().parse::<u64>().ok()
        };
        let key = POLL_TOPICS[topic].0;
        let missing = if title.is_empty() {
            Some(String::from("Write a question"))
        } else if title.len() > MAX_TITLE_BYTES {
            Some(String::from("Shorten the question"))
        } else {
            match value.map(|v| xcr_sdk::polls_and_deposit_filter::check_poll_parameter(key, v)) {
                None => Some(String::from("Enter a whole number")),
                Some(Err(e)) => Some(e.to_owned()),
                Some(Ok(())) => None,
            }
        };
        if let Some(m) = &missing
            && !title.is_empty()
        {
            widgets::error(ui, pal, m);
        }
        if widgets::primary(ui, pal, "Open the poll", missing.is_none()).clicked()
            && let Some(v) = value
        {
            let cmd = Command::Together(TogetherCommand::CreatePoll {
                title: title.clone(),
                topic: key.to_owned(),
                value: v,
                days: st.poll_days,
            });
            let mut r = Review::new("You're opening a poll", "Open the poll", cmd)
                .line("Question", title)
                .line("About", POLL_TOPICS[topic].1);
            if topic != 0 {
                r = r.line("Suggested value", v.to_string());
            }
            review = Some(
                r.line("Closes", format!("in {} days", st.poll_days))
                    .line("Network fee", fee().format_display())
                    .warn(POLLS_CHANGE_NO_RULE),
            );
        }
    });

    widgets::group_header(ui, pal, "Let someone vote for you");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Their @handle or address",
            &mut st.delegate,
            "@name",
            PasteField::Delegate,
            &mut st.paste,
        );
        let ok = !st.delegate.trim().is_empty();
        if widgets::primary(ui, pal, "Choose them", ok).clicked() {
            let d = st.delegate.trim().to_owned();
            let cmd = Command::Together(TogetherCommand::Delegate(d.clone()));
            review = Some(
                who(Review::new("You're choosing who votes for you", "Let them vote", cmd), "Votes for you", &d)
                    .line("Network fee", "None")
                    .warn("They can vote in polls for you until you choose someone else. They can't touch your money.")
                    .warn(POLLS_CHANGE_NO_RULE),
            );
        }
        ui.label(
            RichText::new(format!("{} wallets have chosen someone.", t.poll_delegates))
                .size(CAPTION)
                .color(pal.text_muted),
        );
    });
    ui.add_space(SPACE_S);
    review
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_reads_naturally() {
        assert_eq!(when(1_000 + 86_400 * 3, 1_000), "in 3 days");
        assert_eq!(when(1_000, 1_000 + 7_200), "2 hours ago");
    }

    #[test]
    fn paste_lands_in_the_field_that_asked() {
        let mut st = State::default();
        st.deliver_paste(PasteField::Claim, "  abc ");
        st.deliver_paste(PasteField::JoinId, "def");
        assert_eq!(st.claim, "abc");
        assert_eq!(st.join_id, "def");
    }
}
