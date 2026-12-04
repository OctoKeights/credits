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

//! Claiming private payments sent to a cold wallet: the online device finds them with the
//! wallet's view key and prepares the claim, the offline device signs it
//! ([`super::cli_cold_sign_offline_with_seed`] reads claim requests too), and the online device
//! sends the signed claims.

use std::net::SocketAddr;
use std::path::Path;
use std::{fs, io};

use crate::node_rpc::rpc_call;
use xcr_crypto::{PublicKey, StealthOutput, open_legacy_stealth_memo_v1, open_stealth_memo};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2};
use xcr_sdk::{
    ColdClaim, ColdClaimReplyCollector, ColdClaimReplyProgress, ColdClaimRequest, MAX_COLD_CLAIMS,
    VerifiedColdClaim, hex_decode_array, hex_encode_into, view_key_from_uri, view_key_to_uri,
};
use xcr_types::{Address, Amount};

use super::{account_key_hex, parse_watch_pubkey_hex};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::stealth::fetch_stealth_outputs;
use crate::wallet_file::load_wallet_seed;

fn corrupt(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("corrupt claim bundle: {what}"),
    )
}

/// The view key (`xcrview1_...`) of the wallet with `seed`, for the online device that finds
/// its private payments. It can't claim or spend anything, but it shows which payments are
/// yours: give it only to your own watch-only device.
pub fn cli_export_view_key_with_seed(seed: &[u8; 32]) -> String {
    view_key_to_uri(&xcr_sdk::stealth_view_key(seed))
}

/// [`cli_export_view_key_with_seed`] for the wallet at `wallet_path`.
pub fn cli_export_view_key(wallet_path: &Path) -> io::Result<String> {
    Ok(cli_export_view_key_with_seed(&load_wallet_seed(
        wallet_path,
    )?))
}

/// The online device's half of a prepared claim: the request the offline device signs, the
/// Pocket key the claims name, and the spend key commitment the signatures are checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdClaimBundle {
    pub request: ColdClaimRequest,
    /// The cold wallet's Pocket key: the payments go to its address.
    pub account_key: PublicKey,
    /// Commitment to the cold wallet's stealth spend key (from its view key).
    pub spend_pub: [u8; 32],
}

impl ColdClaimBundle {
    /// The request as QR parts (one code for a single payment).
    pub fn request_qr_parts(&self) -> Vec<String> {
        self.request.to_qr_parts()
    }

    /// A collector for the offline device's reply, for an app that scans its QR parts one at a
    /// time. Hand the claims it completes to [`cold_claim_submit`].
    pub fn reply_collector(&self) -> io::Result<ColdClaimReplyCollector> {
        ColdClaimReplyCollector::new(crate::cli_chain(), self.request.clone(), self.spend_pub)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
    }

    /// `request\naccount key (66 hex)\nspend_pub (64 hex)\n`.
    pub fn to_text(&self) -> String {
        let mut out = self.request.to_uri();
        out.push('\n');
        out.push_str(&account_key_hex(&self.account_key));
        out.push('\n');
        hex_encode_into(&mut out, &self.spend_pub);
        out.push('\n');
        out
    }

    /// Reads [`Self::to_text`].
    pub fn from_text(text: &str) -> io::Result<Self> {
        let mut lines = text.lines();
        let request = lines
            .next()
            .and_then(|l| ColdClaimRequest::from_uri(l).ok())
            .ok_or_else(|| corrupt("invalid claim request"))?;
        let account_key = lines
            .next()
            .and_then(parse_watch_pubkey_hex)
            .ok_or_else(|| corrupt("invalid pubkey"))?;
        let spend_pub = lines
            .next()
            .and_then(|l| hex_decode_array::<32>(l.trim()))
            .ok_or_else(|| corrupt("invalid spend key"))?;
        if account_key.to_address() != request.claimant() {
            return Err(corrupt("the pubkey is not the claiming Pocket's"));
        }
        Ok(Self {
            request,
            account_key,
            spend_pub,
        })
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        fs::write(path, self.to_text())
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        Self::from_text(&fs::read_to_string(path)?)
    }
}

/// One private payment the view key found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundColdPayment {
    pub one_time_address: Address,
    pub amount: Amount,
    /// The note the payer sent with it, if any.
    pub memo: Option<String>,
}

/// What [`cold_claim_prepare`] found.
#[derive(Clone, Debug)]
pub struct ColdClaimPrepared {
    /// Unclaimed outputs scanned.
    pub scanned: usize,
    /// Every unclaimed payment to the cold wallet.
    pub found: Vec<FoundColdPayment>,
    /// The claim for the first [`MAX_COLD_CLAIMS`] of them (`None` if there is nothing to
    /// claim). Claim the rest in another round once these are in.
    pub bundle: Option<ColdClaimBundle>,
}

/// Scans `outputs` with the view key, in parallel for a large batch.
fn scan_with_view_key(
    view: &xcr_crypto::StealthViewKey,
    outputs: &[StealthOutputRecordV2],
) -> Vec<(FoundColdPayment, [u8; 32])> {
    let scan = |slice: &[StealthOutputRecordV2]| -> Vec<(FoundColdPayment, [u8; 32])> {
        slice
            .iter()
            .filter_map(|(one_time_address, amount, eph, view_tag, memo, kem_ct)| {
                let candidate = StealthOutput {
                    ephemeral_pub: *eph,
                    kem_ciphertext: kem_ct.clone(),
                    view_tag: *view_tag,
                    one_time_address: *one_time_address,
                };
                let (kdf, memo_key) = view.scan_and_open_with_memo_key(&candidate)?;
                // Older outputs used the retired cipher: read-only legacy fallback.
                let memo = open_stealth_memo(&memo_key, memo)
                    .or_else(|| open_legacy_stealth_memo_v1(&memo_key, memo))
                    .or_else(|| open_legacy_stealth_memo_v1(&kdf, memo));
                Some((
                    FoundColdPayment {
                        one_time_address: *one_time_address,
                        amount: *amount,
                        memo,
                    },
                    kdf,
                ))
            })
            .collect()
    };
    if outputs.len() < 128 {
        return scan(outputs);
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 16);
    let chunk = outputs.len().div_ceil(threads);
    std::thread::scope(|s| {
        let handles: Vec<_> = outputs
            .chunks(chunk)
            .map(|c| s.spawn(move || scan(c)))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// Online watch-only claim step 1, in memory: finds the cold wallet's unclaimed private
/// payments with its view key (`xcrview1_...`, from `export-view-key`) and prepares the claim
/// of up to [`MAX_COLD_CLAIMS`] of them into the Pocket of `account_key_hex66` (from
/// `export-pubkey`). Needs no private key.
pub fn cold_claim_prepare(
    view_key_uri: &str,
    account_key_hex66: &str,
    node_addr: SocketAddr,
) -> io::Result<ColdClaimPrepared> {
    let view = view_key_from_uri(view_key_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid view key (run `xcr-cli export-view-key` on the cold wallet)",
        )
    })?;
    let account_key = parse_watch_pubkey_hex(account_key_hex66).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid 66-hex watch-only pubkey (run `xcr-cli export-pubkey` on cold wallet)",
        )
    })?;
    let outputs = fetch_stealth_outputs(node_addr)?;
    let hits = scan_with_view_key(&view, &outputs);
    let claims: Vec<ColdClaim> = hits
        .iter()
        .take(MAX_COLD_CLAIMS)
        .map(|(p, kdf)| ColdClaim {
            one_time_address: p.one_time_address,
            kdf: *kdf,
            amount: p.amount,
        })
        .collect();
    let bundle = if claims.is_empty() {
        None
    } else {
        Some(ColdClaimBundle {
            request: ColdClaimRequest::new(account_key.to_address(), claims)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
            account_key,
            spend_pub: view.spend_pub(),
        })
    };
    Ok(ColdClaimPrepared {
        scanned: outputs.len(),
        found: hits.into_iter().map(|(p, _)| p).collect(),
        bundle,
    })
}

/// Online watch-only claim step 1: [`cold_claim_prepare`], saving the claim bundle to
/// `bundle_path` when there is something to claim.
pub fn cli_cold_claim_prepare(
    view_key_uri: &str,
    account_key_hex66: &str,
    bundle_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<ColdClaimPrepared> {
    let prepared = cold_claim_prepare(view_key_uri, account_key_hex66, node_addr)?;
    if let Some(bundle) = &prepared.bundle {
        bundle.save(bundle_path)?;
    }
    Ok(prepared)
}

/// What a node said about one claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdClaimOutcome {
    pub one_time_address: Address,
    pub accepted: bool,
    /// What reached the Pocket (zero if refused).
    pub claimed: Amount,
    pub new_pocket_balance: Amount,
    pub message: String,
}

/// Sends claims a [`ColdClaimBundle::reply_collector`] completed, one by one.
pub fn cold_claim_submit(
    bundle: &ColdClaimBundle,
    claims: &[VerifiedColdClaim],
    node_addr: SocketAddr,
) -> io::Result<Vec<ColdClaimOutcome>> {
    let mut outcomes = Vec::with_capacity(claims.len());
    for c in claims {
        let resp = rpc_call(
            node_addr,
            &NodeRpcRequest::ClaimStealthUtxo {
                one_time_address: c.claim.one_time_address,
                claimant_pocket: bundle.request.claimant(),
                claimant_pubkey: bundle.account_key,
                spend_pub: bundle.spend_pub,
                kdf: c.claim.kdf,
                claim_signature: c.signature.clone(),
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        outcomes.push(match resp {
            NodeRpcResponse::StealthClaimReceipt {
                accepted,
                claimed_amount,
                new_pocket_balance,
                message,
                ..
            } => ColdClaimOutcome {
                one_time_address: c.claim.one_time_address,
                accepted,
                claimed: if accepted {
                    claimed_amount
                } else {
                    Amount::ZERO
                },
                new_pocket_balance,
                message,
            },
            other => ColdClaimOutcome {
                one_time_address: c.claim.one_time_address,
                accepted: false,
                claimed: Amount::ZERO,
                new_pocket_balance: Amount::ZERO,
                message: format!("unexpected reply: {other:?}"),
            },
        });
    }
    Ok(outcomes)
}

/// Online watch-only claim step 3, in memory: checks the offline device's reply (the whole
/// `xcrclaimsig1_...` text or its QR parts in any order) and sends the claims. Nothing is sent
/// unless every signature is a valid claim into the bundle's Pocket.
pub fn cold_claim_broadcast(
    bundle: &ColdClaimBundle,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<Vec<ColdClaimOutcome>> {
    let mut collector = bundle.reply_collector()?;
    let claims = match collector
        .add(&signed_reply.replace(',', " "))
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("air-gapped claim reply refused: {e}"),
            )
        })? {
        ColdClaimReplyProgress::Complete(claims) => claims,
        ColdClaimReplyProgress::Partial { have, count } => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the reply is incomplete: {have} of {count} QR parts given"),
            ));
        }
    };
    cold_claim_submit(bundle, &claims, node_addr)
}

/// Online watch-only claim step 3: [`cold_claim_broadcast`] with the bundle saved at
/// `bundle_path`.
pub fn cli_cold_claim_broadcast(
    bundle_path: &Path,
    signed_reply: &str,
    node_addr: SocketAddr,
) -> io::Result<Vec<ColdClaimOutcome>> {
    cold_claim_broadcast(
        &ColdClaimBundle::load(bundle_path)?,
        signed_reply,
        node_addr,
    )
}
