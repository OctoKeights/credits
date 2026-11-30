//! Deeds and endorsements panels (Wallet tab) and the deposit filter panel (Advanced tab).
//! Everything that signs goes through the review step (`crate::review`, `docs/DESIGN.md`).

use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Color32, RichText};
use xcr_cli::deeds_and_endorsements::{
    DeedView, EndorsementView, check_deed_fields, check_endorsement_fields, deed_fee,
};
use xcr_types::Address;

use crate::backend::ownership::{LookupResult, OwnershipCommand};
use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::review::{self, Review};
use crate::theme_qr::ThemePalette;

/// How long a new endorsement stays in force: label and days (`0` for no end date).
const VALIDITY: [(&str, u32); 4] = [
    ("30 days", 30),
    ("1 year", 365),
    ("2 years", 730),
    ("No end date", 0),
];

/// What the panels remember between frames.
pub struct OwnershipUi {
    /// The wallet and network a refresh was last asked for.
    requested_for: Option<(Address, ActiveNetworkMode)>,
    show_issue_deed: bool,
    keep_deed: bool,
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
    endorse_validity: usize,
    proof_input: String,
}

impl Default for OwnershipUi {
    fn default() -> Self {
        Self {
            requested_for: None,
            show_issue_deed: false,
            keep_deed: true,
            deed_recipient: String::new(),
            deed_collection: String::new(),
            deed_title: String::new(),
            deed_content: String::new(),
            lookup_id: String::new(),
            deed_send_to: String::new(),
            content_check: String::new(),
            show_endorse: false,
            endorse_subject: String::new(),
            endorse_schema: String::new(),
            endorse_claim: String::new(),
            endorse_validity: 1,
            proof_input: String::new(),
        }
    }
}

fn send(cmd_tx: &mpsc::Sender<UserCommand>, c: OwnershipCommand) {
    let _ = cmd_tx.send(UserCommand::Ownership(c));
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn button(ui: &mut egui::Ui, pal: &ThemePalette, label: &str, enabled: bool) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(label).strong().color(Color32::WHITE)).fill(pal.btn),
    )
}

fn field(ui: &mut egui::Ui, value: &mut String, hint: &str) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .margin(egui::Margin::symmetric(8, 7))
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    )
}

fn hex(a: &Address) -> String {
    xcr_types::hex_encode(a.as_bytes())
}

/// "you" for this wallet, else the short address.
fn who(a: &Address, me: &Address) -> String {
    if a == me {
        String::from("you")
    } else {
        a.short_hex()
    }
}

/// A plain date for a unix time (UTC).
fn date(unix: u64) -> String {
    xcr_sdk::utc_date_string(unix)
}

fn endorsement_status(e: &EndorsementView, now: u64) -> (String, bool) {
    if e.revoked {
        ("Revoked".into(), false)
    } else if e.expiry_unix != 0 && now >= e.expiry_unix {
        (format!("Expired {}", date(e.expiry_unix)), false)
    } else if e.expiry_unix == 0 {
        ("In force, no end date".into(), true)
    } else {
        (format!("In force until {}", date(e.expiry_unix)), true)
    }
}

/// Deeds and endorsements cards, shown under the Wallet tab.
pub fn render_deeds_and_endorsements(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut OwnershipUi,
    cmd_tx: &mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
) {
    if snap.locked || !snap.initialized {
        return;
    }
    let key = (snap.pocket_address, snap.active_mode);
    if !snap.ownership.is_loaded_for(&key) && st.requested_for != Some(key) {
        st.requested_for = Some(key);
        send(cmd_tx, OwnershipCommand::Refresh);
    }
    ui.add_space(8.0);
    render_deeds_card(ui, snap, st, cmd_tx, pal);
    ui.add_space(8.0);
    render_endorsements_card(ui, snap, st, cmd_tx, pal);
}

fn render_deeds_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut OwnershipUi,
    cmd_tx: &mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
) {
    let me = snap.pocket_address;
    let own = &snap.ownership;
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new("🎫 Deeds").size(17.5).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(!own.busy, egui::Button::new("⟳ Refresh"))
                    .clicked()
                {
                    send(cmd_tx, OwnershipCommand::Refresh);
                }
            });
        });
        ui.label(
            RichText::new(
                "One-of-a-kind items you hold: a ticket, a warranty, a licence, a bill of lading. Only the holder can pass a deed on, and nobody else can move it for them.",
            )
            .color(pal.muted),
        );
        ui.add_space(6.0);
        if own.holdings.deeds.is_empty() {
            let msg = if own.loaded_for.is_some() {
                "You don't hold any deeds yet."
            } else {
                "Loading your deeds…"
            };
            ui.label(RichText::new(msg).color(pal.muted));
        }
        for d in &own.holdings.deeds {
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&d.title).strong());
                    ui.label(RichText::new(format!("· {}", d.collection)).color(pal.muted));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Details").clicked() {
                            st.lookup_id = d.id.to_hex();
                            st.content_check.clear();
                            send(
                                cmd_tx,
                                OwnershipCommand::Lookup {
                                    id_text: d.id.to_hex(),
                                },
                            );
                        }
                    });
                });
                ui.label(
                    RichText::new(format!("Issued by {}", who(&d.issuer, &me)))
                        .small()
                        .color(pal.muted),
                );
            });
        }

        ui.add_space(6.0);
        ui.label("Look up a deed or endorsement by its id:");
        ui.horizontal(|ui| {
            let w = ui.available_width() - 90.0;
            ui.add(
                egui::TextEdit::singleline(&mut st.lookup_id)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text("64-character id")
                    .desired_width(w.max(120.0)),
            );
            if ui.button("Look Up").clicked() {
                st.content_check.clear();
                send(
                    cmd_tx,
                    OwnershipCommand::Lookup {
                        id_text: st.lookup_id.clone(),
                    },
                );
            }
        });
        match &own.lookup {
            Some(LookupResult::Deed { deed, history }) => {
                render_deed_details(ui, snap, st, pal, deed, history);
            }
            Some(LookupResult::Endorsement(e)) => {
                ui.add_space(4.0);
                render_endorsement_details(ui, pal, e, &me);
            }
            Some(LookupResult::NotFound(why)) => {
                ui.label(RichText::new(why).color(pal.red));
            }
            None => {}
        }

        ui.add_space(6.0);
        ui.checkbox(&mut st.show_issue_deed, "Issue a new deed");
        if st.show_issue_deed {
            render_issue_deed(ui, snap, st, pal);
        }
    });
}

fn render_deed_details(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut OwnershipUi,
    pal: &ThemePalette,
    deed: &DeedView,
    history: &[(u64, String)],
) {
    let me = snap.pocket_address;
    ui.add_space(4.0);
    pal.well_frame(12, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(format!("{} · {}", deed.title, deed.collection)).strong());
        ui.label(
            RichText::new(format!("Deed id {}", deed.id))
                .small()
                .monospace()
                .color(pal.muted),
        );
        if ui.small_button("📋 Copy ID").clicked() {
            ui.ctx().copy_text(deed.id.to_hex());
        }
        ui.label(RichText::new("Issued by").small().color(pal.muted));
        xcr_ui::address_groups(ui, pal, &hex(&deed.issuer), 13.0, 8);
        ui.label(
            RichText::new(if deed.holder == me {
                "Held by you"
            } else {
                "Held by"
            })
            .small()
            .color(pal.muted),
        );
        if deed.holder != me {
            xcr_ui::address_groups(ui, pal, &hex(&deed.holder), 13.0, 8);
        }
        ui.label(
            RichText::new(format!("Content fingerprint {}", deed.content_hash))
                .small()
                .monospace()
                .color(pal.muted),
        );
        ui.label("Check the content: paste the exact text the deed stands for.");
        field(
            ui,
            &mut st.content_check,
            "e.g. Expo 2027, 3 March, Row A Seat 12",
        );
        if !st.content_check.is_empty() {
            if deed.content_matches(&st.content_check) {
                ui.label(RichText::new("✔ Matches this deed.").color(pal.green));
            } else {
                ui.label(RichText::new("✗ Doesn't match. Check every character.").color(pal.red));
            }
        }
        ui.add_space(4.0);
        ui.label(RichText::new("Your record of this deed").strong());
        if history.is_empty() {
            ui.label(
                RichText::new("This wallet hasn't held or issued it.")
                    .small()
                    .color(pal.muted),
            );
        }
        for (ts, line) in history {
            ui.label(RichText::new(format!("{}  {line}", date(*ts))).small());
        }
        if deed.holder == me {
            ui.add_space(6.0);
            ui.label("Send it to (@handle or address):");
            field(
                ui,
                &mut st.deed_send_to,
                "@alice.xcr or 64-character address",
            );
            let to = st.deed_send_to.trim().to_owned();
            let can = !to.is_empty() && snap.available_wallet_balance() >= deed_fee();
            if button(ui, pal, "Review sending this deed", can).clicked() {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're sending a deed",
                        format!("Send \"{}\"", deed.title),
                        UserCommand::Ownership(OwnershipCommand::SendDeed {
                            deed_id: deed.id,
                            title: deed.title.clone(),
                            recipient: to.clone(),
                        }),
                    )
                    .hero(deed.title.clone())
                    .address("To", to)
                    .line("Collection", deed.collection.clone())
                    .line("Network fee", deed_fee().format_display())
                    .warn(
                        "Once sent, only the new holder can send it back. Check the whole address.",
                    ),
                );
            }
        }
    });
}

fn render_issue_deed(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut OwnershipUi,
    pal: &ThemePalette,
) {
    pal.well_frame(12, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.columns(2, |c| {
            c[0].label("Collection (up to 24 characters):");
            field(&mut c[0], &mut st.deed_collection, "EXPO-2027");
            c[1].label("Title (up to 48 characters):");
            field(&mut c[1], &mut st.deed_title, "Row A, Seat 12");
        });
        ui.label("What it stands for (only its fingerprint goes on-chain):");
        ui.add(
            egui::TextEdit::multiline(&mut st.deed_content)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("Expo 2027, 3 March, Row A Seat 12")
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        ui.checkbox(&mut st.keep_deed, "Keep it myself");
        if !st.keep_deed {
            ui.label("Issue it to (@handle or address):");
            field(ui, &mut st.deed_recipient, "@alice.xcr or 64-character address");
        }
        let recipient = if st.keep_deed {
            snap.full_address_hex.clone()
        } else {
            st.deed_recipient.trim().to_owned()
        };
        let check = check_deed_fields(&st.deed_collection, &st.deed_title, &st.deed_content)
            .and_then(|()| {
                if recipient.is_empty() {
                    Err("Enter who receives the deed.".into())
                } else if snap.available_wallet_balance() < deed_fee() {
                    Err("Not enough XCR available for the network fee.".into())
                } else {
                    Ok(())
                }
            });
        if let Err(why) = &check
            && (!st.deed_title.is_empty() || !st.deed_collection.is_empty())
        {
            ui.label(RichText::new(why).small().color(pal.gold));
        }
        if button(ui, pal, "Review new deed", check.is_ok()).clicked() {
            let fp = xcr_sdk::deed_content_hash(&st.deed_content).to_hex();
            review::request(
                ui.ctx(),
                Review::new(
                    "You're issuing a deed",
                    format!("Issue \"{}\"", st.deed_title.trim()),
                    UserCommand::Ownership(OwnershipCommand::IssueDeed {
                        recipient: recipient.clone(),
                        collection: st.deed_collection.trim().to_owned(),
                        title: st.deed_title.trim().to_owned(),
                        content: st.deed_content.clone(),
                    }),
                )
                .hero(st.deed_title.trim().to_owned())
                .address(if st.keep_deed { "Held by (you)" } else { "To" }, recipient)
                .line("Collection", st.deed_collection.trim().to_owned())
                .line("Content fingerprint", format!("{}…", &fp[..16]))
                .line("Network fee", deed_fee().format_display())
                .warn("Keep the exact text it stands for: anyone checking the deed needs it, and it can't be changed later."),
            );
        }
    });
}

fn render_endorsement_details(
    ui: &mut egui::Ui,
    pal: &ThemePalette,
    e: &EndorsementView,
    me: &Address,
) {
    let (status, good) = endorsement_status(e, now_unix());
    pal.well_frame(12, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(format!("Endorsement · {}", e.schema)).strong());
        ui.label(RichText::new(status).color(if good { pal.green } else { pal.red }));
        ui.label(RichText::new(format!("By {} about {}", who(&e.endorser, me), who(&e.subject, me))).small());
        ui.label(
            RichText::new("Only a fingerprint of the claim is on-chain. Ask the person for their proof to see and check the claim.")
                .small()
                .color(pal.muted),
        );
    });
}

fn render_endorsements_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut OwnershipUi,
    cmd_tx: &mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
) {
    let me = snap.pocket_address;
    let own = &snap.ownership;
    let now = now_unix();
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("✅ Endorsements").size(17.5).strong());
        ui.label(
            RichText::new(
                "A signed claim one person makes about another, such as \"passed our safety audit\". Only a fingerprint goes on-chain; the claim travels as a proof the person shows to whoever needs to check it.",
            )
            .color(pal.muted),
        );

        ui.add_space(6.0);
        ui.label(RichText::new("About you").strong());
        if own.holdings.about_me.is_empty() {
            ui.label(RichText::new("No endorsements about you yet.").small().color(pal.muted));
        }
        for e in &own.holdings.about_me {
            let (status, good) = endorsement_status(e, now);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&e.schema).strong());
                ui.label(RichText::new(format!("from {}", who(&e.endorser, &me))).color(pal.muted));
                ui.label(RichText::new(status).small().color(if good { pal.green } else { pal.red }));
            });
        }

        ui.add_space(6.0);
        ui.label(RichText::new("You issued").strong());
        if own.holdings.issued.is_empty() {
            ui.label(RichText::new("You haven't endorsed anyone yet.").small().color(pal.muted));
        }
        for (e, proof) in &own.holdings.issued {
            let (status, good) = endorsement_status(e, now);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(&e.schema).strong());
                ui.label(RichText::new(format!("about {}", who(&e.subject, &me))).color(pal.muted));
                ui.label(RichText::new(status).small().color(if good { pal.green } else { pal.red }));
                if let Some(p) = proof
                    && ui.small_button("📋 Copy Proof").clicked()
                {
                    ui.ctx().copy_text(p.clone());
                }
                if !e.revoked && ui.small_button("Revoke").clicked() {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're revoking an endorsement",
                            "Revoke endorsement",
                            UserCommand::Ownership(OwnershipCommand::RevokeEndorsement { id: e.id }),
                        )
                        .hero(e.schema.clone())
                        .address("About", hex(&e.subject))
                        .line("Endorsement id", format!("{}…", &e.id.to_hex()[..16]))
                        .line("Network fee", "None")
                        .warn("Revoking is permanent. Anyone who checks their proof will see it's withdrawn."),
                    );
                }
            });
        }
        if let Some(p) = &own.new_proof {
            ui.add_space(4.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("✔ Proof for the person you endorsed. Copy it and send it to them; it's the only copy of the claim.")
                        .color(pal.green),
                );
                ui.label(RichText::new(p).small().monospace());
                if ui.button("📋 Copy Proof").clicked() {
                    ui.ctx().copy_text(p.clone());
                }
            });
        }

        ui.add_space(6.0);
        ui.label(RichText::new("Check an endorsement someone shows you").strong());
        ui.horizontal(|ui| {
            let w = ui.available_width() - 70.0;
            ui.add(
                egui::TextEdit::singleline(&mut st.proof_input)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text("xcrclaim1_…")
                    .desired_width(w.max(120.0)),
            );
            if ui.button("Check").clicked() {
                send(
                    cmd_tx,
                    OwnershipCommand::CheckProof {
                        proof_text: st.proof_input.clone(),
                    },
                );
            }
        });
        match &own.proof_check {
            Some(Ok(c)) => {
                let good = c.verdict == xcr_sdk::EndorsementVerdict::Valid;
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new(c.verdict.describe()).color(if good { pal.green } else { pal.red }),
                    );
                    ui.label(RichText::new(format!("[{}] {}", c.endorsement.schema, c.claim)).strong());
                    ui.label(RichText::new("Endorsed by").small().color(pal.muted));
                    xcr_ui::address_groups(ui, pal, &hex(&c.endorsement.endorser), 13.0, 8);
                    ui.label(RichText::new("About").small().color(pal.muted));
                    xcr_ui::address_groups(ui, pal, &hex(&c.endorsement.subject), 13.0, 8);
                    ui.label(
                        RichText::new("Make sure the endorser is who you think: compare their address with one you trust.")
                            .small()
                            .color(pal.muted),
                    );
                });
            }
            Some(Err(why)) => {
                ui.label(RichText::new(why).color(pal.red));
            }
            None => {}
        }

        ui.add_space(6.0);
        ui.checkbox(&mut st.show_endorse, "Endorse someone");
        if st.show_endorse {
            render_issue_endorsement(ui, snap, st, pal);
        }
    });
}

fn render_issue_endorsement(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    st: &mut OwnershipUi,
    pal: &ThemePalette,
) {
    pal.well_frame(12, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label("About (@handle or address):");
        field(ui, &mut st.endorse_subject, "@alice.xcr or 64-character address");
        ui.label("Type (up to 32 characters):");
        field(ui, &mut st.endorse_schema, "AUDIT-PASS");
        ui.label("The claim (stays off-chain, in the proof you give them):");
        ui.add(
            egui::TextEdit::multiline(&mut st.endorse_claim)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("Passed our 2026 safety audit")
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            ui.label("In force for:");
            for (i, (label, _)) in VALIDITY.iter().enumerate() {
                ui.radio_value(&mut st.endorse_validity, i, *label);
            }
        });
        let subject = st.endorse_subject.trim().to_owned();
        let check = check_endorsement_fields(&st.endorse_schema, &st.endorse_claim).and_then(|()| {
            if subject.is_empty() {
                Err("Enter who you're endorsing.".into())
            } else if snap.available_wallet_balance() < deed_fee() {
                Err("Not enough XCR available for the network fee.".into())
            } else {
                Ok(())
            }
        });
        if let Err(why) = &check
            && !st.endorse_schema.is_empty()
        {
            ui.label(RichText::new(why).small().color(pal.gold));
        }
        if button(ui, pal, "Review endorsement", check.is_ok()).clicked() {
            let (label, days) = VALIDITY[st.endorse_validity.min(VALIDITY.len() - 1)];
            review::request(
                ui.ctx(),
                Review::new(
                    "You're endorsing",
                    format!("Endorse ({})", st.endorse_schema.trim()),
                    UserCommand::Ownership(OwnershipCommand::IssueEndorsement {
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
                .line("Network fee", deed_fee().format_display())
                .warn("Your address signs this claim publicly. You can revoke it later, but not edit it."),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_cli::deeds_and_endorsements::EndorsementView;
    use xcr_types::{Amount, Hash32};

    fn me() -> Address {
        Address::from_bytes([0x11; 32])
    }

    fn deed() -> DeedView {
        DeedView {
            id: Hash32::from_bytes([0x42; 32]),
            issuer: Address::from_bytes([0x22; 32]),
            holder: me(),
            collection: "EXPO-2027".into(),
            title: "Row A, Seat 12".into(),
            content_hash: xcr_sdk::deed_content_hash("Expo 2027, Row A Seat 12"),
        }
    }

    fn snapshot() -> UiSnapshot {
        let mut s = UiSnapshot {
            initialized: true,
            pocket_address: me(),
            full_address_hex: hex(&me()),
            balance: Amount::from_credits(10).unwrap(),
            ..UiSnapshot::default()
        };
        s.ownership.loaded_for = Some((me(), s.active_mode));
        s.ownership.holdings.deeds = vec![deed()];
        s.ownership.holdings.issued = vec![(
            EndorsementView {
                id: Hash32::from_bytes([0x43; 32]),
                endorser: me(),
                subject: Address::from_bytes([0x33; 32]),
                schema: "AUDIT-PASS".into(),
                claim_commitment: Hash32::ZERO,
                expiry_unix: 0,
                revoked: false,
            },
            Some("xcrclaim1_example".into()),
        )];
        s.ownership.lookup = Some(LookupResult::Deed {
            deed: deed(),
            history: vec![(
                1_800_000_000,
                "It came to you: arrived in your wallet".into(),
            )],
        });
        s
    }

    fn harness(st: OwnershipUi, tx: mpsc::Sender<UserCommand>) -> Harness<'static, OwnershipUi> {
        let snap = snapshot();
        let pal = ThemePalette::light();
        let mut h = Harness::builder()
            .with_size(egui::vec2(900.0, 2400.0))
            .build_state(
                move |ctx, st: &mut OwnershipUi| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        render_deeds_and_endorsements(ui, &snap, st, &tx, &pal);
                    });
                    review::show(ctx, &pal, &tx);
                },
                st,
            );
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        h.run();
        h
    }

    #[test]
    fn sending_a_deed_goes_through_the_review() {
        let (tx, rx) = mpsc::channel();
        let st = OwnershipUi {
            deed_send_to: "@maya".into(),
            ..OwnershipUi::default()
        };
        let mut h = harness(st, tx);
        assert!(rx.try_recv().is_err(), "loaded panel asked for a refresh");
        h.get_by_label("Review sending this deed").click();
        h.run();
        assert!(
            rx.try_recv().is_err(),
            "sent before the review was confirmed"
        );
        h.get_by_label("Send \"Row A, Seat 12\"").click();
        h.run();
        match rx.try_recv() {
            Ok(UserCommand::Ownership(OwnershipCommand::SendDeed {
                deed_id, recipient, ..
            })) => {
                assert_eq!(deed_id, deed().id);
                assert_eq!(recipient, "@maya");
            }
            other => panic!("expected SendDeed, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn revoking_an_endorsement_goes_through_the_review() {
        let (tx, rx) = mpsc::channel();
        let mut h = harness(OwnershipUi::default(), tx);
        h.get_by_label("Revoke").click();
        h.run();
        assert!(
            rx.try_recv().is_err(),
            "revoked before the review was confirmed"
        );
        h.get_by_label("Revoke endorsement").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::Ownership(OwnershipCommand::RevokeEndorsement { id }))
                if id == Hash32::from_bytes([0x43; 32])
        ));
    }

    #[test]
    fn an_unloaded_panel_asks_for_a_refresh_once() {
        let (tx, rx) = mpsc::channel();
        let snap = UiSnapshot {
            initialized: true,
            ..UiSnapshot::default()
        };
        let pal = ThemePalette::light();
        let mut h = Harness::builder().build_state(
            move |ctx, st: &mut OwnershipUi| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    render_deeds_and_endorsements(ui, &snap, st, &tx, &pal);
                });
            },
            OwnershipUi::default(),
        );
        h.run();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::Ownership(OwnershipCommand::Refresh))
        ));
        assert!(rx.try_recv().is_err(), "asked more than once");
    }
}
