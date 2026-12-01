//! Deeds and endorsements, on the Ownership screen under You. Anything that signs opens the
//! review sheet.

use egui::{RichText, Ui};
use xcr_cli::deeds_and_endorsements::{
    DeedView, EndorsementView, check_deed_fields, check_endorsement_fields, deed_fee,
};
use xcr_cli::ownership_panel::{LookupResult, OwnershipCommand};
use xcr_types::Address;

use super::Review;
use super::theme::{CAPTION, Palette, SPACE_S};
use super::widgets::{self, Leading, Tone};
use crate::core::{Command, Controller, Network, Snapshot};

/// How long a new endorsement stays in force, in days (`0` for no end date).
const VALIDITY: [(u32, &str); 4] = [
    (30, "30 days"),
    (365, "1 year"),
    (730, "2 years"),
    (0, "No end"),
];

#[derive(Default)]
pub struct State {
    requested_for: Option<(Address, Network)>,
    show_issue_deed: bool,
    give_deed: bool,
    deed_recipient: String,
    deed_collection: String,
    deed_title: String,
    deed_content: String,
    lookup_id: String,
    deed_send_to: String,
    content_check: String,
    show_endorse: bool,
    endorse_subject: String,
    endorse_schema: String,
    endorse_claim: String,
    endorse_days: Option<u32>,
    pub(super) proof_input: String,
    /// The proof field's Paste button was tapped; the shell delivers the clipboard next frame.
    pub(super) paste_requested: bool,
    show_filter: bool,
    filter_form_for: Option<(Address, Network)>,
    filter_min: String,
    filter_only_approved: bool,
    filter_allowlist: String,
}

fn cmd(c: OwnershipCommand) -> Command {
    Command::Ownership(c)
}

fn hex(a: &Address) -> String {
    xcr_types::hex_encode(a.as_bytes())
}

fn who(a: &Address, me: &Address) -> String {
    if a == me {
        String::from("you")
    } else {
        a.short_hex()
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn status(e: &EndorsementView, now: u64) -> (String, bool) {
    if e.revoked {
        ("Revoked".into(), false)
    } else if e.expiry_unix != 0 && now >= e.expiry_unix {
        (
            format!("Expired {}", xcr_sdk::utc_date_string(e.expiry_unix)),
            false,
        )
    } else if e.expiry_unix == 0 {
        ("In force".into(), true)
    } else {
        (
            format!("Until {}", xcr_sdk::utc_date_string(e.expiry_unix)),
            true,
        )
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    if !snap.ready() {
        return None;
    }
    let key = (snap.address, snap.network);
    if !snap.ownership.is_loaded_for(&key) && st.requested_for != Some(key) {
        st.requested_for = Some(key);
        ctrl.send(cmd(OwnershipCommand::Refresh));
    }
    let mut review = None;
    widgets::group_header(ui, pal, "Deeds");
    deeds_card(ui, pal, snap, ctrl, st, &mut review);
    widgets::group_header(ui, pal, "Endorsements");
    endorsements_card(ui, pal, snap, ctrl, st, &mut review);
    review
}

fn deeds_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    review: &mut Option<Review>,
) {
    let me = snap.address;
    let own = &snap.ownership;
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if own.holdings.deeds.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Deed,
                if own.loaded_for.is_some() { "No deeds yet" } else { "Loading…" },
                "One-of-a-kind items: a ticket, a warranty, a licence. Only the holder can pass one on.",
            );
        }
        for (i, d) in own.holdings.deeds.iter().enumerate() {
            if i > 0 {
                widgets::row_divider(ui, pal, 52.0);
            }
            let issued = format!("{} · issued by {}", d.collection, who(&d.issuer, &me));
            if widgets::list_row(
                ui,
                pal,
                Leading::Icon(xcr_ui::Icon::Deed, xcr_ui::Tone::Info),
                &d.title,
                &issued,
                "›",
                None,
            )
            .clicked()
            {
                st.lookup_id = d.id.to_hex();
                st.content_check.clear();
                ctrl.send(cmd(OwnershipCommand::Lookup {
                    id_text: d.id.to_hex(),
                }));
            }
        }
        ui.add_space(SPACE_S);
        widgets::field(ui, pal, "Look up a deed or endorsement", &mut st.lookup_id, "64-character id");
        if widgets::secondary(ui, pal, "Look up").clicked() {
            st.content_check.clear();
            ctrl.send(cmd(OwnershipCommand::Lookup {
                id_text: st.lookup_id.clone(),
            }));
        }
        match &own.lookup {
            Some(LookupResult::Deed { deed, history }) => {
                deed_details(ui, pal, snap, st, deed, history, review);
            }
            Some(LookupResult::Endorsement(e)) => {
                let (s, good) = status(e, now_unix());
                widgets::kv(ui, pal, "Endorsement", RichText::new(&e.schema).strong());
                widgets::kv(ui, pal, "Status", RichText::new(s).color(if good { pal.success } else { pal.danger }));
                widgets::kv(ui, pal, "By", who(&e.endorser, &me));
                widgets::kv(ui, pal, "About", who(&e.subject, &me));
                widgets::note(ui, pal, "Ask the person for their proof to see and check the claim.");
            }
            Some(LookupResult::NotFound(why)) => widgets::error(ui, pal, why),
            None => {}
        }
        ui.add_space(SPACE_S);
        if widgets::secondary(
            ui,
            pal,
            if st.show_issue_deed { "Close" } else { "Issue a new deed" },
        )
        .clicked()
        {
            st.show_issue_deed = !st.show_issue_deed;
        }
        if st.show_issue_deed {
            issue_deed(ui, pal, snap, st, review);
        }
    });
}

fn deed_details(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    deed: &DeedView,
    history: &[(u64, String)],
    review: &mut Option<Review>,
) {
    let me = snap.address;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        &format!("{} · {}", deed.title, deed.collection),
    );
    widgets::label(ui, pal, "Issued by");
    widgets::address_groups(ui, pal, &hex(&deed.issuer));
    if deed.holder == me {
        widgets::kv(ui, pal, "Held by", "you");
    } else {
        widgets::label(ui, pal, "Held by");
        widgets::address_groups(ui, pal, &hex(&deed.holder));
    }
    widgets::field(
        ui,
        pal,
        "Check the content",
        &mut st.content_check,
        "The exact text it stands for",
    );
    if !st.content_check.is_empty() {
        if deed.content_matches(&st.content_check) {
            widgets::ok_line(ui, pal, "Matches this deed.");
        } else {
            widgets::error(ui, pal, "Doesn't match. Check every character.");
        }
    }
    widgets::label(ui, pal, "Your record of this deed");
    if history.is_empty() {
        widgets::note(ui, pal, "This wallet hasn't held or issued it.");
    }
    for (ts, line) in history {
        ui.label(
            RichText::new(format!("{}  {line}", xcr_sdk::utc_date_string(*ts)))
                .size(CAPTION)
                .color(pal.text),
        );
    }
    if deed.holder == me {
        widgets::field(
            ui,
            pal,
            "Send it to",
            &mut st.deed_send_to,
            "@handle or address",
        );
        let to = st.deed_send_to.trim().to_owned();
        let can = !to.is_empty() && snap.busy.is_none() && snap.available() >= deed_fee();
        if widgets::primary(ui, pal, "Review sending this deed", can).clicked() {
            *review = Some(
                Review::new(
                    "You're sending a deed",
                    format!("Send \"{}\"", deed.title),
                    cmd(OwnershipCommand::SendDeed {
                        deed_id: deed.id,
                        title: deed.title.clone(),
                        recipient: to.clone(),
                    }),
                )
                .hero(deed.title.clone())
                .address("To", to)
                .line("Collection", deed.collection.clone())
                .line("Network fee", snap.show(deed_fee()))
                .warn("Once sent, only the new holder can send it back."),
            );
        }
    }
}

fn issue_deed(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    review: &mut Option<Review>,
) {
    widgets::field(ui, pal, "Collection", &mut st.deed_collection, "EXPO-2027");
    widgets::field(ui, pal, "Title", &mut st.deed_title, "Row A, Seat 12");
    widgets::field(
        ui,
        pal,
        "What it stands for",
        &mut st.deed_content,
        "Expo 2027, 3 March, Row A Seat 12",
    );
    ui.horizontal(|ui| {
        widgets::switch(ui, pal, &mut st.give_deed, "Issue it to someone else");
        ui.label(RichText::new("Issue it to someone else").color(pal.text));
    });
    if st.give_deed {
        widgets::field(ui, pal, "To", &mut st.deed_recipient, "@handle or address");
    }
    let recipient = if st.give_deed {
        st.deed_recipient.trim().to_owned()
    } else {
        snap.full_address_hex.clone()
    };
    let check =
        check_deed_fields(&st.deed_collection, &st.deed_title, &st.deed_content).and_then(|()| {
            if recipient.is_empty() {
                Err("Enter who receives the deed.".into())
            } else if snap.available() < deed_fee() {
                Err("Not enough XCR available for the network fee.".into())
            } else {
                Ok(())
            }
        });
    if let Err(why) = &check
        && !st.deed_title.is_empty()
    {
        widgets::note(ui, pal, why);
    }
    if widgets::primary(
        ui,
        pal,
        "Review new deed",
        check.is_ok() && snap.busy.is_none(),
    )
    .clicked()
    {
        let fp = xcr_sdk::deed_content_hash(&st.deed_content).to_hex();
        *review = Some(
            Review::new(
                "You're issuing a deed",
                format!("Issue \"{}\"", st.deed_title.trim()),
                cmd(OwnershipCommand::IssueDeed {
                    recipient: recipient.clone(),
                    collection: st.deed_collection.trim().to_owned(),
                    title: st.deed_title.trim().to_owned(),
                    content: st.deed_content.clone(),
                }),
            )
            .hero(st.deed_title.trim().to_owned())
            .address(if st.give_deed { "To" } else { "Held by (you)" }, recipient)
            .line("Collection", st.deed_collection.trim().to_owned())
            .line("Content fingerprint", format!("{}…", &fp[..16]))
            .line("Network fee", snap.show(deed_fee()))
            .warn("Keep the exact text it stands for: anyone checking the deed needs it."),
        );
    }
}

fn endorsements_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    review: &mut Option<Review>,
) {
    let me = snap.address;
    let own = &snap.ownership;
    let now = now_unix();
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "About you");
        if own.holdings.about_me.is_empty() {
            widgets::note(ui, pal, "No endorsements about you yet.");
        }
        for e in &own.holdings.about_me {
            let (s, good) = status(e, now);
            widgets::status_row(
                ui,
                pal,
                Leading::Icon(xcr_ui::Icon::Confirmed, xcr_ui::Tone::Success),
                &e.schema,
                &format!("from {}", who(&e.endorser, &me)),
                "",
                if good {
                    xcr_ui::StatusChip::new(xcr_ui::Tone::Success, xcr_ui::Icon::Confirmed, s)
                } else {
                    xcr_ui::StatusChip::new(xcr_ui::Tone::Danger, xcr_ui::Icon::Failed, s)
                },
            );
        }
        ui.add_space(SPACE_S);
        widgets::card_title(ui, pal, "You issued");
        if own.holdings.issued.is_empty() {
            widgets::note(ui, pal, "You haven't endorsed anyone yet.");
        }
        for (e, proof) in &own.holdings.issued {
            let (s, _) = status(e, now);
            widgets::list_row(
                ui,
                pal,
                Leading::Icon(xcr_ui::Icon::Edit, xcr_ui::Tone::Info),
                &e.schema,
                &format!("about {}", who(&e.subject, &me)),
                &s,
                None,
            );
            ui.horizontal(|ui| {
                if let Some(p) = proof
                    && widgets::pill(ui, pal, "Copy proof").clicked()
                {
                    ui.ctx().copy_text(p.clone());
                }
                if !e.revoked && widgets::pill(ui, pal, "Revoke").clicked() {
                    *review = Some(
                        Review::new(
                            "You're revoking an endorsement",
                            "Revoke",
                            cmd(OwnershipCommand::RevokeEndorsement { id: e.id }),
                        )
                        .hero(e.schema.clone())
                        .address("About", hex(&e.subject))
                        .line("Network fee", "None")
                        .warn("Revoking is permanent. Anyone who checks their proof will see it's withdrawn."),
                    );
                }
            });
        }
        if let Some(p) = &own.new_proof {
            widgets::callout(
                ui,
                pal,
                Tone::Info,
                "Proof for the person you endorsed. Send it to them: it's the only copy of the claim.",
            );
            if widgets::secondary(ui, pal, "Copy proof").clicked() {
                ui.ctx().copy_text(p.clone());
            }
        }

        ui.add_space(SPACE_S);
        widgets::card_title(ui, pal, "Check an endorsement");
        let (_, paste) = widgets::field_with_action(
            ui,
            pal,
            "Proof someone showed you",
            &mut st.proof_input,
            "xcrclaim1_…",
            Some("Paste"),
        );
        if paste {
            st.paste_requested = true;
        }
        if widgets::secondary(ui, pal, "Check").clicked() {
            ctrl.send(cmd(OwnershipCommand::CheckProof {
                proof_text: st.proof_input.clone(),
            }));
        }
        match &own.proof_check {
            Some(Ok(c)) => {
                let good = c.verdict == xcr_sdk::EndorsementVerdict::Valid;
                widgets::callout(
                    ui,
                    pal,
                    if good { Tone::Info } else { Tone::Danger },
                    c.verdict.describe(),
                );
                widgets::kv(ui, pal, "Claim", RichText::new(format!("[{}] {}", c.endorsement.schema, c.claim)).strong());
                widgets::label(ui, pal, "Endorsed by");
                widgets::address_groups(ui, pal, &hex(&c.endorsement.endorser));
                widgets::label(ui, pal, "About");
                widgets::address_groups(ui, pal, &hex(&c.endorsement.subject));
                widgets::note(ui, pal, "Compare the endorser's address with one you trust.");
            }
            Some(Err(why)) => widgets::error(ui, pal, why),
            None => {}
        }

        ui.add_space(SPACE_S);
        if widgets::secondary(ui, pal, if st.show_endorse { "Close" } else { "Endorse someone" }).clicked() {
            st.show_endorse = !st.show_endorse;
        }
        if st.show_endorse {
            endorse(ui, pal, snap, st, review);
        }
    });
}

fn endorse(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    review: &mut Option<Review>,
) {
    widgets::field(
        ui,
        pal,
        "About",
        &mut st.endorse_subject,
        "@handle or address",
    );
    widgets::field(ui, pal, "Type", &mut st.endorse_schema, "AUDIT-PASS");
    widgets::field(
        ui,
        pal,
        "The claim (stays off-chain)",
        &mut st.endorse_claim,
        "Passed our 2026 safety audit",
    );
    widgets::label(ui, pal, "In force for");
    let mut days = st.endorse_days.unwrap_or(365);
    widgets::segmented(ui, pal, &mut days, &VALIDITY);
    st.endorse_days = Some(days);
    let subject = st.endorse_subject.trim().to_owned();
    let check = check_endorsement_fields(&st.endorse_schema, &st.endorse_claim).and_then(|()| {
        if subject.is_empty() {
            Err("Enter who you're endorsing.".into())
        } else if snap.available() < deed_fee() {
            Err("Not enough XCR available for the network fee.".into())
        } else {
            Ok(())
        }
    });
    if let Err(why) = &check
        && !st.endorse_schema.is_empty()
    {
        widgets::note(ui, pal, why);
    }
    if widgets::primary(
        ui,
        pal,
        "Review endorsement",
        check.is_ok() && snap.busy.is_none(),
    )
    .clicked()
    {
        let label = VALIDITY
            .iter()
            .find(|(d, _)| *d == days)
            .map_or("", |(_, l)| *l);
        *review = Some(
            Review::new(
                "You're endorsing",
                "Endorse",
                cmd(OwnershipCommand::IssueEndorsement {
                    subject: subject.clone(),
                    schema: st.endorse_schema.trim().to_owned(),
                    claim: st.endorse_claim.clone(),
                    valid_days: days,
                }),
            )
            .hero(st.endorse_schema.trim().to_owned())
            .address("About", subject)
            .line("Claim", st.endorse_claim.trim().to_owned())
            .line("In force for", label)
            .line("Network fee", snap.show(deed_fee()))
            .warn(
                "Your address signs this claim publicly. You can revoke it later, but not edit it.",
            ),
        );
    }
}

/// The deposit filter, under Settings: refuse tiny unwanted payments.
pub fn deposit_filter(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    if !snap.ready() {
        return None;
    }
    let key = (snap.address, snap.network);
    if !snap.ownership.is_loaded_for(&key) && st.requested_for != Some(key) {
        st.requested_for = Some(key);
        ctrl.send(cmd(OwnershipCommand::Refresh));
    }
    let current = snap.ownership.deposit_filter.as_ref();
    if st.filter_form_for != Some(key)
        && let Some(f) = current
    {
        st.filter_form_for = Some(key);
        st.filter_min = if f.active && !f.min_deposit.is_zero() {
            f.min_deposit.to_decimal_string()
        } else {
            String::new()
        };
        st.filter_only_approved = f.only_approved;
        st.filter_allowlist = f.allowlist.iter().map(hex).collect::<Vec<_>>().join(", ");
    }
    let mut review = None;
    widgets::group_header(ui, pal, "Deposit filter");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let status = match current {
            Some(f) => f.summary(),
            None if snap.ownership.loaded_for.is_some() => {
                "This network node can't show your filter yet.".to_owned()
            }
            None => "Checking…".to_owned(),
        };
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(xcr_ui::Icon::Filter, xcr_ui::Tone::Info),
            "Refuse tiny payments",
            &status,
            "›",
            None,
        )
        .clicked()
        {
            st.show_filter = !st.show_filter;
        }
        if !st.show_filter {
            return;
        }
        widgets::note(
            ui,
            pal,
            "Your own choice: only you can set, change or turn it off. A refused payment never leaves the sender's wallet.",
        );
        widgets::field(ui, pal, "Minimum payment (XCR)", &mut st.filter_min, "1.00");
        ui.horizontal(|ui| {
            widgets::switch(ui, pal, &mut st.filter_only_approved, "Only approved senders");
            ui.label(RichText::new("Only approved senders").color(pal.text));
        });
        widgets::field(
            ui,
            pal,
            "Approved senders, always accepted",
            &mut st.filter_allowlist,
            "@payroll.xcr, @family.xcr",
        );
        let min = if st.filter_min.trim().is_empty() {
            Some(xcr_types::Amount::ZERO)
        } else {
            xcr_sdk::parse_decimal_xcr(st.filter_min.trim())
        };
        let allowlist = xcr_cli::deposit_filter::split_allowlist(&st.filter_allowlist);
        let check = match min {
            None => Err("Enter the minimum as an amount, e.g. 1.00."),
            Some(_) if allowlist.len() > xcr_cli::deposit_filter::MAX_ALLOWLIST => {
                Err("That's more approved senders than a filter holds.")
            }
            Some(m) if m.is_zero() && !st.filter_only_approved => {
                Err("Set a minimum, or only accept approved senders.")
            }
            Some(_) if st.filter_only_approved && allowlist.is_empty() => {
                Err("Add at least one approved sender.")
            }
            Some(_) => Ok(()),
        };
        if let Err(why) = check
            && !st.filter_min.is_empty()
        {
            widgets::note(ui, pal, why);
        }
        if widgets::primary(ui, pal, "Review filter", check.is_ok() && snap.busy.is_none())
            .clicked()
            && let Some(min) = min
        {
            let mut r = Review::new(
                "You're setting your deposit filter",
                "Turn on filter",
                cmd(OwnershipCommand::SetDepositFilter {
                    min_deposit: min,
                    only_approved: st.filter_only_approved,
                    allowlist: allowlist.clone(),
                }),
            )
            .hero(if st.filter_only_approved {
                "Approved senders only".to_owned()
            } else {
                format!("Minimum {}", snap.show(min))
            });
            if !st.filter_only_approved {
                r = r.line("Refuse payments under", snap.show(min));
            }
            for a in &allowlist {
                r = r.line("Always accept", a.clone());
            }
            review = Some(r.line("Network fee", "None").warn(
                "Refused payments are turned away before they reach you, and the sender is told why. Credits wallets also check it before paying you privately.",
            ));
        }
        if current.is_some_and(|f| f.active)
            && widgets::secondary(ui, pal, "Turn off").clicked()
        {
            review = Some(
                Review::new(
                    "You're turning off your deposit filter",
                    "Turn off filter",
                    cmd(OwnershipCommand::ClearDepositFilter),
                )
                .hero("Accept payments of any size")
                .line("Network fee", "None"),
            );
        }
    });
    review
}
