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

//! Private receiving: the wallet's stealth address, publishing it, and scanning for and
//! claiming payments sent to it.

use crate::wallet_file::WalletFile;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_crypto::{
    Keypair, StealthKeypair, StealthOutput, open_legacy_stealth_memo_v1, open_stealth_memo,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV2};
use xcr_sdk::EncryptedActivityLog;
use xcr_types::{Address, Amount};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed};

/// Exports the wallet's `Pocket` address and shareable `address/private:...` Stealth Meta-Address URI.
pub fn cli_stealth_address(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    let master = load_wallet_seed(wallet_path)?;
    let pocket_seed = xcr_sdk::pocket_secret(&master);
    let pocket_addr = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, pocket_seed).address();
    let stealth_kp = xcr_sdk::stealth_keypair(&master);
    Ok((pocket_addr, stealth_kp.meta_address().to_uri()))
}

/// Tuple `(one_time_address, amount, was_claimed, updated_pocket_balance, decrypted_memo)` returned by `cli_scan_and_claim_stealth_v2`.
pub type StealthScanMatchV2 = (Address, Amount, bool, Amount, Option<String>);

///Tuple `(one_time_address, amount, was_claimed, updated_pocket_balance)` returned by `cli_scan_and_claim_stealth`.
pub type StealthScanMatch = (Address, Amount, bool, Amount);

/// Scans unspent network stealth outputs using the wallet's `1-byte` view tag (`99.6%` fast reject),
/// decrypts any attached X25519 memo, and optionally sweeps matching outputs into `Pocket`.
pub fn cli_scan_and_claim_stealth_v2(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    claim_matches: bool,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    let master = load_wallet_seed(wallet_path)?;
    scan_and_claim_stealth_v2_inner(&master, Some(wallet_path), node_addr, claim_matches, None)
}

/// In-memory seed variant of [`cli_scan_and_claim_stealth_v2`] with optional `O(1)` negative-cache
/// skipping of previously rejected `one_time_address` outputs and multi-core `std::thread::scope`
/// parallel ECDH scanning for cold batches (`>= 128` unscanned outputs).
pub fn cli_scan_and_claim_stealth_v2_with_seed(
    seed: &[u8; 32],
    node_addr: SocketAddr,
    claim_matches: bool,
    skip_non_mine: Option<&mut HashSet<Address>>,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    scan_and_claim_stealth_v2_inner(seed, None, node_addr, claim_matches, skip_non_mine)
}

pub(crate) type MatchedStealthCandidate = (Address, Amount, [u8; 32], Option<String>);

pub(crate) fn scan_stealth_slice(
    stealth_kp: &StealthKeypair,
    slice: &[StealthOutputRecordV2],
    record_non_mine: bool,
) -> (Vec<MatchedStealthCandidate>, Vec<Address>) {
    let mut hits = Vec::new();
    let mut rejected = if record_non_mine {
        Vec::with_capacity(slice.len())
    } else {
        Vec::new()
    };
    for (one_time_address, utxo_amt, ephemeral_pub, view_tag, enc_memo, kem_ct) in slice {
        let candidate = StealthOutput {
            ephemeral_pub: *ephemeral_pub,
            kem_ciphertext: kem_ct.clone(),
            view_tag: *view_tag,
            one_time_address: *one_time_address,
        };
        if let Some((kdf, memo_key)) = stealth_kp.scan_and_open_with_memo_key(&candidate) {
            // Current senders seal under the memo key. Outputs announced before XCR-07 used the
            // retired cipher, under the memo key or (oldest) under `kdf`: read-only fallback.
            let dec_memo = open_stealth_memo(&memo_key, enc_memo)
                .or_else(|| open_legacy_stealth_memo_v1(&memo_key, enc_memo))
                .or_else(|| open_legacy_stealth_memo_v1(&kdf, enc_memo));
            hits.push((*one_time_address, *utxo_amt, kdf, dec_memo));
        } else if record_non_mine {
            rejected.push(*one_time_address);
        }
    }
    (hits, rejected)
}

/// Every unclaimed stealth output `node_addr` knows, paged, or in one reply from a node that
/// doesn't page them.
pub(crate) fn fetch_stealth_outputs(
    node_addr: SocketAddr,
) -> io::Result<Vec<StealthOutputRecordV2>> {
    match xcr_net::fetch_all_stealth_outputs(node_addr, Duration::from_millis(2_500)) {
        Ok(outputs) => Ok(outputs),
        Err(_) => {
            let NodeRpcResponse::StealthOutputs { outputs } = rpc_call(
                node_addr,
                &NodeRpcRequest::GetStealthOutputs,
                DEFAULT_RPC_TIMEOUT,
            )?
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected GetStealthOutputs reply",
                ));
            };
            Ok(outputs
                .into_iter()
                .map(|(a, amt, eph, vt, ct)| (a, amt, eph, vt, Vec::new(), ct))
                .collect())
        }
    }
}

pub(crate) fn scan_and_claim_stealth_v2_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    node_addr: SocketAddr,
    claim_matches: bool,
    mut skip_non_mine: Option<&mut HashSet<Address>>,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    let pocket_kp = xcr_sdk::pocket_keypair(master);
    let pocket_addr = pocket_kp.address();

    let stealth_kp = xcr_sdk::stealth_keypair(master);

    let outputs = fetch_stealth_outputs(node_addr)?;

    let total_scanned = outputs.len();
    let record_non_mine = skip_non_mine.is_some();
    let unscanned: Vec<StealthOutputRecordV2> = match skip_non_mine.as_deref() {
        Some(seen) => outputs
            .into_iter()
            .filter(|(addr, ..)| !seen.contains(addr))
            .collect(),
        None => outputs,
    };

    let (hits, newly_rejected) = if unscanned.len() >= 128 {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16);
        let chunk_len = unscanned.len().div_ceil(threads);
        std::thread::scope(|s| {
            let kp_ref = &stealth_kp;
            let mut handles = Vec::with_capacity(threads);
            for chunk in unscanned.chunks(chunk_len) {
                handles.push(s.spawn(move || scan_stealth_slice(kp_ref, chunk, record_non_mine)));
            }
            let mut all_hits = Vec::new();
            let mut all_rej = if record_non_mine {
                Vec::with_capacity(unscanned.len())
            } else {
                Vec::new()
            };
            for h in handles {
                let (part_hits, part_rej) = h.join().unwrap();
                all_hits.extend(part_hits);
                all_rej.extend(part_rej);
            }
            (all_hits, all_rej)
        })
    } else {
        scan_stealth_slice(&stealth_kp, &unscanned, record_non_mine)
    };

    if let Some(ref mut seen) = skip_non_mine {
        if seen.len() > 100_000 {
            seen.clear();
        }
        seen.extend(newly_rejected);
    }

    let mut matched = Vec::with_capacity(hits.len());
    for (one_time_address, utxo_amt, kdf, dec_memo) in hits {
        if !claim_matches {
            matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
            continue;
        }
        let sig64 = stealth_kp.sign_claim(&crate::cli_chain(), &one_time_address, &pocket_addr);
        let claim_resp = rpc_call(
            node_addr,
            &NodeRpcRequest::ClaimStealthUtxo {
                one_time_address,
                claimant_pocket: pocket_addr,
                claimant_pubkey: pocket_kp.public_key(),
                spend_pub: stealth_kp.meta_address().spend_pub,
                kdf,
                claim_signature: sig64,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match claim_resp {
            NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                new_pocket_balance,
                ..
            } => {
                if let Some(wp) = wallet_path_opt {
                    EncryptedActivityLog::append_and_persist(
                        &cli_sidecar_path(wp, "history"),
                        master,
                        "received",
                        claimed_amount,
                        one_time_address.short_hex(),
                        dec_memo.as_deref().unwrap_or(""),
                    );
                }
                matched.push((
                    one_time_address,
                    claimed_amount,
                    true,
                    new_pocket_balance,
                    dec_memo,
                ));
            }
            _ => matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo)),
        }
    }
    Ok((total_scanned, matched))
}

/// Scans unspent network stealth outputs using the wallet's `1-byte` view tag (`99.6%` fast reject)
/// and optionally sweeps/claims matching outputs into the wallet's spendable `Pocket`.
pub fn cli_scan_and_claim_stealth(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    claim_matches: bool,
) -> io::Result<(usize, Vec<StealthScanMatch>)> {
    let (scanned, v2) = cli_scan_and_claim_stealth_v2(wallet_path, node_addr, claim_matches)?;
    let v1 = v2
        .into_iter()
        .map(|(a, amt, ok, bal, _)| (a, amt, ok, bal))
        .collect();
    Ok((scanned, v1))
}

/// Publishes the wallet's stealth address to `node_addr`'s directory and returns its short code
/// (`xcrsid1_...`), which payers resolve and check against the address's hash.
pub fn cli_publish_stealth_address_with_seed(
    master_seed: &[u8; 32],
    node_addr: SocketAddr,
) -> io::Result<String> {
    let meta = xcr_sdk::stealth_keypair(master_seed).meta_address();
    match rpc_call(
        node_addr,
        &NodeRpcRequest::PublishStealthAddress {
            meta_bytes: meta.to_bytes(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::StealthAddressPublished { id } if id == meta.id() => Ok(meta.short_code()),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// [`cli_publish_stealth_address_with_seed`] for the wallet at `wallet_path`.
pub fn cli_publish_stealth_address(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<String> {
    cli_publish_stealth_address_with_seed(&load_wallet_seed(wallet_path)?, node_addr)
}
