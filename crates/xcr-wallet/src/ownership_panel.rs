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

//! The deeds, endorsements and deposit filter panels' commands, shared by Credits Desktop and
//! Credits Mobile. Each app keeps an [`OwnershipSnapshot`] in its UI state, runs commands on its
//! worker thread with [`run`], and applies the returned [`OwnershipUpdate`].

use std::net::SocketAddr;
use std::path::Path;

use xcr_net::NodeRpcResponse;
use xcr_types::{Address, Amount, Hash32};

use crate::deposit_filter::{
    DepositFilterView, clear_deposit_filter_with_seed, get_deposit_filter,
    set_deposit_filter_with_seed,
};

use crate::deeds_and_endorsements::{
    CheckedEndorsement, DeedView, EndorsementView, WalletHoldings, check_endorsement_proof_text,
    describe_deed_event, issue_deed_with_seed, issue_endorsement_with_seed, load_wallet_holdings,
    lookup_deed_or_endorsement, parse_id, remember_issued_proof, revoke_endorsement_with_seed,
    send_deed_with_seed,
};

/// What the panels can ask for. Commands that sign are sent only from a review's confirm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnershipCommand {
    /// Reloads what this wallet holds and has issued.
    Refresh,
    IssueDeed {
        recipient: String,
        collection: String,
        title: String,
        content: String,
    },
    SendDeed {
        deed_id: Hash32,
        title: String,
        recipient: String,
    },
    /// Looks up a deed or endorsement by id (typed or picked from a list).
    Lookup {
        id_text: String,
    },
    IssueEndorsement {
        subject: String,
        schema: String,
        claim: String,
        /// `0` for no end date.
        valid_days: u32,
    },
    RevokeEndorsement {
        id: Hash32,
    },
    /// Checks an endorsement proof someone showed you.
    CheckProof {
        proof_text: String,
    },
    /// Sets this wallet's deposit filter. `allowlist` holds `@handle`s or addresses.
    SetDepositFilter {
        min_deposit: Amount,
        only_approved: bool,
        allowlist: Vec<String>,
    },
    /// Turns this wallet's deposit filter off.
    ClearDepositFilter,
}

/// A deed or endorsement looked up by id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupResult {
    /// A deed, with this wallet's own record of it: `(unix time, description)`, oldest first.
    Deed {
        deed: DeedView,
        history: Vec<(u64, String)>,
    },
    Endorsement(EndorsementView),
    NotFound(String),
}

/// What the panels show. `K` identifies the wallet and network it was loaded for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnershipSnapshot<K> {
    /// The wallet and network the holdings were loaded for.
    pub loaded_for: Option<K>,
    pub holdings: WalletHoldings,
    pub lookup: Option<LookupResult>,
    /// The proof of the endorsement just issued, to copy and give the subject.
    pub new_proof: Option<String>,
    pub proof_check: Option<Result<CheckedEndorsement, String>>,
    /// This wallet's deposit filter, once read (`None` if this node can't say).
    pub deposit_filter: Option<DepositFilterView>,
    /// A command is running.
    pub busy: bool,
}

impl<K> Default for OwnershipSnapshot<K> {
    fn default() -> Self {
        Self {
            loaded_for: None,
            holdings: WalletHoldings::default(),
            lookup: None,
            new_proof: None,
            proof_check: None,
            deposit_filter: None,
            busy: false,
        }
    }
}

/// What one command changed. Apply it with [`OwnershipSnapshot::apply`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnershipUpdate {
    pub holdings: Option<WalletHoldings>,
    /// `Some(None)` clears the lookup panel.
    pub lookup: Option<Option<LookupResult>>,
    pub new_proof: Option<String>,
    pub proof_check: Option<Result<CheckedEndorsement, String>>,
    pub deposit_filter: Option<DepositFilterView>,
    /// A message for the user, and whether it's good news.
    pub toast: Option<(String, bool)>,
}

impl<K: PartialEq> OwnershipSnapshot<K> {
    /// Applies `u`, recording that the holdings now belong to `key`.
    pub fn apply(&mut self, u: OwnershipUpdate, key: K) {
        if let Some(h) = u.holdings {
            self.holdings = h;
            self.loaded_for = Some(key);
        }
        if let Some(l) = u.lookup {
            self.lookup = l;
        }
        if let Some(p) = u.new_proof {
            self.new_proof = Some(p);
        }
        if let Some(c) = u.proof_check {
            self.proof_check = Some(c);
        }
        if let Some(f) = u.deposit_filter {
            self.deposit_filter = Some(f);
        }
    }

    /// Whether the holdings shown belong to `key`.
    pub fn is_loaded_for(&self, key: &K) -> bool {
        self.loaded_for.as_ref() == Some(key)
    }
}

/// Where a command runs: the wallet's seed, its encrypted deed journal, and a node.
pub struct OwnershipCtx<'a> {
    pub seed: &'a [u8; 32],
    pub journal: &'a Path,
    pub node: SocketAddr,
    pub now_unix: u64,
    /// The holdings need loading even if the command doesn't change them.
    pub needs_load: bool,
}

/// `Ok((id, message))` for an accepted receipt, `Err(why)` otherwise.
fn receipt(res: std::io::Result<NodeRpcResponse>) -> Result<(Hash32, String), String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        }) => Ok((contract_id, message)),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(other) => Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

/// The file name of a wallet's deed journal on a network (`"practice"` or `"mainnet"`), kept
/// next to its other files.
pub fn journal_file_name(owner: &Address, network: &str) -> String {
    format!("deeds-{}-{network}.dat", owner.short_hex())
}

/// Runs one command. Blocks on the network; call it from a worker thread.
pub fn run(cmd: OwnershipCommand, ctx: &OwnershipCtx<'_>) -> OwnershipUpdate {
    let OwnershipCtx {
        seed,
        journal,
        node,
        now_unix,
        needs_load,
    } = *ctx;
    let me = xcr_sdk::pocket_keypair(seed).address();
    let mut u = OwnershipUpdate::default();
    let mut reload = true;
    match cmd {
        OwnershipCommand::Refresh => {}
        OwnershipCommand::IssueDeed {
            recipient,
            collection,
            title,
            content,
        } => {
            let salt = xcr_sdk::random_salt16("XCR.APP.DEED_ISSUE.V1");
            match receipt(issue_deed_with_seed(
                seed,
                &recipient,
                &collection,
                &title,
                &content,
                salt,
                node,
            )) {
                Ok((id, _)) => {
                    let to_self = recipient.trim() == xcr_types::hex_encode(me.as_bytes());
                    if !to_self {
                        let note = format!("to {}", recipient.trim());
                        xcr_sdk::journal_record(journal, seed, xcr_sdk::DEED_ISSUED, &id, &note);
                    }
                    u.toast = Some((format!("Deed \"{}\" issued.", title.trim()), true));
                }
                Err(e) => u.toast = Some((format!("Couldn't issue the deed: {e}"), false)),
            }
        }
        OwnershipCommand::SendDeed {
            deed_id,
            title,
            recipient,
        } => {
            let salt = xcr_sdk::random_salt16("XCR.APP.DEED_SEND.V1");
            match receipt(send_deed_with_seed(seed, deed_id, &recipient, salt, node)) {
                Ok(_) => {
                    let note = format!("to {}", recipient.trim());
                    xcr_sdk::journal_record(journal, seed, xcr_sdk::DEED_SENT, &deed_id, &note);
                    u.lookup = Some(None);
                    u.toast = Some((format!("Sent \"{title}\" to {}.", recipient.trim()), true));
                }
                Err(e) => u.toast = Some((format!("Couldn't send the deed: {e}"), false)),
            }
        }
        OwnershipCommand::Lookup { id_text } => {
            reload = needs_load;
            let result = match parse_id(&id_text) {
                Err(e) => LookupResult::NotFound(e),
                Ok(id) => match lookup_deed_or_endorsement(id, node) {
                    Ok((Some(deed), _)) => LookupResult::Deed {
                        history: xcr_sdk::journal_entries_for(journal, seed, &deed.id)
                            .iter()
                            .map(|e| (e.timestamp_unix, describe_deed_event(e)))
                            .collect(),
                        deed,
                    },
                    Ok((None, Some(e))) => LookupResult::Endorsement(e),
                    Ok((None, None)) => {
                        LookupResult::NotFound("Nothing with this id is on the network.".into())
                    }
                    Err(e) => LookupResult::NotFound(format!("Couldn't look it up: {e}")),
                },
            };
            u.lookup = Some(Some(result));
        }
        OwnershipCommand::IssueEndorsement {
            subject,
            schema,
            claim,
            valid_days,
        } => {
            let salt = xcr_sdk::random_salt16("XCR.APP.ENDORSE.V1");
            let expiry = if valid_days == 0 {
                0
            } else {
                now_unix.saturating_add(u64::from(valid_days) * 86_400)
            };
            match issue_endorsement_with_seed(seed, &subject, &schema, &claim, expiry, salt, node) {
                Ok((proof, resp)) => match receipt(Ok(resp)) {
                    Ok(_) => {
                        remember_issued_proof(seed, journal, &proof);
                        u.new_proof = Some(proof.to_text());
                        u.toast = Some((
                            "Endorsement issued. Copy the proof and give it to them.".into(),
                            true,
                        ));
                    }
                    Err(e) => u.toast = Some((format!("Couldn't endorse: {e}"), false)),
                },
                Err(e) => u.toast = Some((format!("Couldn't endorse: {e}"), false)),
            }
        }
        OwnershipCommand::RevokeEndorsement { id } => {
            u.toast = Some(
                match receipt(revoke_endorsement_with_seed(seed, id, node)) {
                    Ok(_) => ("Endorsement revoked.".into(), true),
                    Err(e) => (format!("Couldn't revoke: {e}"), false),
                },
            );
        }
        OwnershipCommand::CheckProof { proof_text } => {
            reload = needs_load;
            u.proof_check = Some(
                match check_endorsement_proof_text(&proof_text, now_unix, node) {
                    Ok(r) => r,
                    Err(e) => Err(format!("Couldn't reach the network: {e}")),
                },
            );
        }
        OwnershipCommand::SetDepositFilter {
            min_deposit,
            only_approved,
            allowlist,
        } => {
            let salt = xcr_sdk::random_salt16("XCR.APP.DEPOSIT_FILTER.V1");
            u.toast = Some(
                match receipt(set_deposit_filter_with_seed(
                    seed,
                    min_deposit,
                    only_approved,
                    &allowlist,
                    salt,
                    node,
                )) {
                    Ok(_) => ("Deposit filter on.".into(), true),
                    Err(e) => (format!("Couldn't set your deposit filter: {e}"), false),
                },
            );
        }
        OwnershipCommand::ClearDepositFilter => {
            let salt = xcr_sdk::random_salt16("XCR.APP.DEPOSIT_FILTER.V1");
            u.toast = Some(
                match receipt(clear_deposit_filter_with_seed(seed, salt, node)) {
                    Ok(_) => ("Deposit filter off.".into(), true),
                    Err(e) => (format!("Couldn't turn your deposit filter off: {e}"), false),
                },
            );
        }
    }
    if reload {
        match load_wallet_holdings(seed, journal, node) {
            Ok(h) => u.holdings = Some(h),
            Err(e) => {
                if u.toast.is_none() {
                    u.toast = Some((format!("Couldn't load your deeds: {e}"), false));
                }
            }
        }
        // A node from before the deposit filter could be read leaves this unknown.
        u.deposit_filter = get_deposit_filter(me, node).ok();
    }
    u
}
