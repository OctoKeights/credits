// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Wallet safety, shared by Credits Desktop and Credits Mobile: look-alike address protection,
//! and envelopes with alerts. (The duress PIN is in [`crate::duress_pin`].)
//!
//! Contacts, past recipients and envelopes live in the wallet notebook
//! (`xcr_sdk::WalletNotebook`). The apps keep a [`SafetyView`] in their UI snapshot, run a
//! [`SafetyAction`] with [`apply`] on their command thread, and add [`review_notes`] to the
//! review sheet before every send.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_sdk::{
    AlertSettings, KnownRecipient, RecipientCheck, WalletNotebook, check_recipient,
    encode_mnemonic_24,
};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

/// Alerts kept in the list; the oldest go first.
pub const MAX_ALERTS: usize = 50;

/// An unexplained drop in balance smaller than this is a fee, not worth an alert.
pub const QUIET_OUTFLOW_BITS: u64 = 10 * MIN_BASE_FEE_BITS;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where a wallet's notebook lives in the app's data folder.
pub fn notebook_path(dir: &Path, wallet: Address) -> PathBuf {
    dir.join(format!("notebook-{}.dat", wallet.short_hex()))
}

/// What the apps show. Lives in their UI snapshot; empty while locked.
#[derive(Clone, Debug, Default)]
pub struct SafetyView {
    pub notebook: WalletNotebook,
    /// Newest first. Kept only while the app runs.
    pub alerts: VecDeque<String>,
    /// Alerts not yet seen.
    pub unseen: usize,
    /// The envelope the next send goes in.
    pub send_envelope: Option<String>,
    /// This wallet has a duress PIN.
    pub duress_on: bool,
    /// Just after setting a duress PIN: the decoy's address and recovery words, shown once.
    pub new_decoy: Option<(String, String)>,
}

impl SafetyView {
    /// Adds an alert at the top of the list.
    pub fn push_alert(&mut self, text: impl Into<String>) {
        self.alerts.push_front(text.into());
        self.alerts.truncate(MAX_ALERTS);
        self.unseen = (self.unseen + 1).min(MAX_ALERTS);
    }

    /// The decoy's address on `network` and its words (the master seed's, which open it on
    /// every network), for the screen that follows setting a duress PIN.
    pub fn show_new_decoy(
        &mut self,
        decoy_seed: &[u8; 32],
        network: xcr_consensus::NetworkProfile,
    ) {
        let keys = xcr_sdk::network_seed(decoy_seed, network);
        let addr = xcr_sdk::pocket_keypair(&keys).address().short_hex();
        self.new_decoy = Some((addr, encode_mnemonic_24(decoy_seed)));
    }
}

/// Something the user did on a safety screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafetyAction {
    AddContact {
        name: String,
        address: String,
    },
    RemoveContact(String),
    /// Both people saw the same check words for this contact's address.
    ConfirmContact(String),
    AddEnvelope {
        name: String,
        limit: Option<Amount>,
    },
    RemoveEnvelope(String),
    /// Put the spend at this index of `notebook.spends` in an envelope (or none).
    AssignSpend {
        index: usize,
        envelope: Option<String>,
    },
    /// Choose the envelope for the next send.
    ChooseEnvelope(Option<String>),
    SetAlerts(AlertSettings),
    MarkAlertsSeen,
    ClearAlerts,
    /// Forget the decoy's words once they've been written down.
    DismissNewDecoy,
}

/// Runs `action` on `view`. Returns `Ok(true)` when the notebook changed and must be saved, or
/// an error to show.
pub fn apply(action: SafetyAction, view: &mut SafetyView) -> Result<bool, String> {
    let now = now_unix();
    let nb = &mut view.notebook;
    match action {
        SafetyAction::AddContact { name, address } => {
            if xcr_sdk::parse_recipient(&address).is_err() {
                return Err("That isn't an address this wallet recognises.".into());
            }
            nb.add_contact(&name, &address, now)?;
        }
        SafetyAction::RemoveContact(a) => nb.remove_contact(&a),
        SafetyAction::ConfirmContact(a) => {
            if !nb.confirm_contact(&a) {
                return Err("Save the address as a contact first.".into());
            }
        }
        SafetyAction::AddEnvelope { name, limit } => nb.add_envelope(&name, limit)?,
        SafetyAction::RemoveEnvelope(n) => {
            nb.remove_envelope(&n);
            if view
                .send_envelope
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(&n))
            {
                view.send_envelope = None;
            }
        }
        SafetyAction::AssignSpend { index, envelope } => {
            if index >= nb.spends.len() {
                return Err("That payment is no longer in the list.".into());
            }
            let alert = nb.assign_spend(index, envelope.as_deref(), now);
            let limits = nb.alerts.limits;
            if let Some(a) = alert.filter(|_| limits) {
                view.push_alert(a);
            }
        }
        SafetyAction::ChooseEnvelope(e) => {
            view.send_envelope = e.filter(|e| nb.envelope(e).is_some());
            return Ok(false);
        }
        SafetyAction::SetAlerts(a) => nb.alerts = a,
        SafetyAction::MarkAlertsSeen => {
            view.unseen = 0;
            return Ok(false);
        }
        SafetyAction::ClearAlerts => {
            view.alerts.clear();
            view.unseen = 0;
            return Ok(false);
        }
        SafetyAction::DismissNewDecoy => {
            view.new_decoy = None;
            return Ok(false);
        }
    }
    Ok(true)
}

/// After a send went through: remember the recipient, put the spend in the chosen envelope, and
/// raise the alerts the user asked for. Returns `true` (the notebook must be saved).
pub fn after_send(view: &mut SafetyView, to: &str, amount: Amount, mainnet: bool) -> bool {
    let envelope = view.send_envelope.take();
    let limit_alert =
        view.notebook
            .record_spend(to, amount, envelope.as_deref(), now_unix(), mainnet);
    let settings = view.notebook.alerts;
    if settings.outgoing {
        view.push_alert(format!(
            "⬆ Sent {} to {}",
            amount.format_display(),
            short_text(to)
        ));
    }
    if let Some(a) = limit_alert.filter(|_| settings.limits) {
        view.push_alert(format!("⚠ {a}"));
    }
    true
}

/// A balance change the wallet's history noticed (`PocketBook::observe`), or a private payment
/// it collected. Raises an alert if the user wants one. Returns the alert text.
pub fn after_balance_change(view: &mut SafetyView, kind: &str, amount: Amount) -> Option<String> {
    let s = view.notebook.alerts;
    let text = match kind {
        xcr_sdk::KIND_RECEIVED if s.incoming => {
            format!("⬇ Received {}", amount.format_display())
        }
        xcr_sdk::KIND_FEE_OR_OTHER if s.outgoing && amount.bits() >= QUIET_OUTFLOW_BITS => {
            format!(
                "⚠ {} left this wallet without a payment from this app. If that wasn't you, move your money to a new wallet.",
                amount.format_display()
            )
        }
        _ => return None,
    };
    view.push_alert(text.clone());
    Some(text)
}

fn short_text(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() <= 24 {
        s.to_owned()
    } else {
        let head: String = s.chars().take(14).collect();
        let tail: String = s
            .chars()
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}…{tail}")
    }
}

/// What the review sheet adds for a send: who the recipient is to this wallet, and the
/// envelope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReviewNotes {
    pub lines: Vec<(String, String)>,
    /// Shown first, above the sheet's own warnings.
    pub warnings: Vec<String>,
    /// The recipient looks like a known one but isn't: the confirm button should say so.
    pub look_alike: bool,
}

/// The review sheet's notes for sending `amount` to `to`.
pub fn review_notes(view: &SafetyView, to: &str, amount: Amount, mainnet: bool) -> ReviewNotes {
    let nb = &view.notebook;
    let mut notes = ReviewNotes::default();
    match check_recipient(to, &nb.known_recipients()) {
        RecipientCheck::Known(KnownRecipient {
            name, confirmed, ..
        }) => {
            let who = match (name, confirmed) {
                (Some(n), true) => format!("{n} (confirmed with check words)"),
                (Some(n), false) => n,
                (None, _) => "Paid before".to_owned(),
            };
            notes.lines.push(("Recipient".into(), who));
        }
        RecipientCheck::New => {
            notes.lines.push(("Recipient".into(), "New".into()));
            notes.warnings.push(
                "First payment to this address. Check all of it with the person, or compare check words (Safety)."
                    .into(),
            );
        }
        RecipientCheck::LookAlike { like, how } => {
            notes.look_alike = true;
            let whose = like.name.map_or_else(
                || "an address you've paid".to_owned(),
                |n| format!("{n}'s address"),
            );
            notes.lines.push(("Recipient".into(), "Look-alike!".into()));
            notes.warnings.push(format!(
                "This looks like {whose} but isn't: {how}. Scammers plant addresses like this. Don't send unless you've checked every character with them."
            ));
        }
    }
    if let Some(env) = view.send_envelope.as_deref() {
        notes.lines.push(("Envelope".into(), env.to_owned()));
        if let Some(w) = nb.spend_warning(env, amount, now_unix(), mainnet) {
            notes.warnings.push(w);
        }
    }
    notes
}

/// Spends this month that aren't in an envelope, newest first, as `(index, spend)`.
pub fn unassigned_spends(view: &SafetyView, mainnet: bool) -> Vec<(usize, &xcr_sdk::Spend)> {
    let month = xcr_sdk::month_of(now_unix());
    let mut v: Vec<_> = view
        .notebook
        .spends
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.mainnet == mainnet && s.envelope.is_none() && xcr_sdk::month_of(s.at_unix) == month
        })
        .collect();
    v.reverse();
    v
}

/// One line per envelope for the screens: name, spent this month, limit and status.
pub fn envelope_rows(
    view: &SafetyView,
    mainnet: bool,
) -> Vec<(String, Amount, Option<Amount>, xcr_sdk::LimitStatus)> {
    let now = now_unix();
    let nb = &view.notebook;
    nb.envelopes
        .iter()
        .map(|e| {
            (
                e.name.clone(),
                nb.spent_this_month(&e.name, now, mainnet),
                e.monthly_limit,
                nb.status(&e.name, now, mainnet),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_notes_flag_new_known_and_look_alike_recipients() {
        let maya = format!("9f2{}b7e", "c".repeat(58));
        let lookalike = format!("9f2{}b7e", "d".repeat(58));
        let maya_text = xcr_crypto::format_payable_address(
            &xcr_crypto::parse_payable_address(&maya).unwrap(),
        );
        let mut v = SafetyView::default();
        apply(
            SafetyAction::AddContact {
                name: "Maya".into(),
                address: maya_text.clone(),
            },
            &mut v,
        )
        .unwrap();
        let xcr = Amount::from_credits(5).unwrap();
        let n = review_notes(&v, &maya_text, xcr, true);
        assert!(!n.look_alike && n.warnings.is_empty());
        assert_eq!(n.lines[0].1, "Maya");

        let n = review_notes(&v, &lookalike, xcr, true);
        assert!(n.look_alike);
        assert!(n.warnings[0].contains("Maya's address"), "{:?}", n.warnings);

        let n = review_notes(&v, "@someone", xcr, true);
        assert!(!n.look_alike);
        assert!(n.warnings[0].starts_with("First payment"));

        apply(
            SafetyAction::ConfirmContact(maya_text.to_ascii_uppercase()),
            &mut v,
        )
        .unwrap();
        assert!(
            review_notes(&v, &maya_text, xcr, true).lines[0]
                .1
                .contains("confirmed")
        );
    }

    #[test]
    fn sends_fill_envelopes_and_raise_alerts() {
        let mut v = SafetyView::default();
        apply(
            SafetyAction::AddEnvelope {
                name: "Food".into(),
                limit: Amount::from_credits(10),
            },
            &mut v,
        )
        .unwrap();
        apply(SafetyAction::ChooseEnvelope(Some("food".into())), &mut v).unwrap();
        let nine = Amount::from_credits(9).unwrap();
        let n = review_notes(&v, "@a", nine, true);
        assert!(n.lines.iter().any(|(k, _)| k == "Envelope"));
        assert!(
            n.warnings.iter().any(|w| w.contains("90%")),
            "{:?}",
            n.warnings
        );

        after_send(&mut v, "@a", nine, true);
        assert_eq!(v.send_envelope, None, "the choice is for one send");
        assert!(v.alerts.iter().any(|a| a.starts_with("⬆ Sent")));
        assert!(v.alerts.iter().any(|a| a.contains("90%")));
        assert_eq!(envelope_rows(&v, true)[0].1, nine);

        // Something left without this app: an alert, but not for a mere fee.
        assert!(
            after_balance_change(&mut v, xcr_sdk::KIND_FEE_OR_OTHER, Amount::from_bits(1))
                .is_none()
        );
        assert!(after_balance_change(&mut v, xcr_sdk::KIND_FEE_OR_OTHER, nine).is_some());
        assert!(after_balance_change(&mut v, xcr_sdk::KIND_RECEIVED, nine).is_some());
        v.notebook.alerts.incoming = false;
        assert!(after_balance_change(&mut v, xcr_sdk::KIND_RECEIVED, nine).is_none());

        // A send without an envelope can be assigned later.
        after_send(&mut v, "@b", nine, true);
        let open = unassigned_spends(&v, true);
        assert_eq!(open.len(), 1);
        let idx = open[0].0;
        apply(
            SafetyAction::AssignSpend {
                index: idx,
                envelope: Some("Food".into()),
            },
            &mut v,
        )
        .unwrap();
        assert!(unassigned_spends(&v, true).is_empty());
    }
}
