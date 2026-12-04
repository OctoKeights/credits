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

//! Many payments at once and repeating ones: multi-payouts, split bills and subscriptions.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use crate::node_rpc::PersistentRpcChannel;
use crate::node_rpc::rpc_call;
use xcr_crypto::{Scalar, derive_stealth_output_with_memo_key, domain_hash, seal_stealth_memo};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    EncryptedActivityLog, PaymentRequestUri, SubscriptionBook, SubscriptionMandate,
    parse_decimal_xcr,
};
use xcr_types::{Amount, Hash32, Transaction, TransactionKind};
use xcr_zk::BulletproofRange64;

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::stealth::cli_stealth_address;
use crate::transfers::{cli_send_bulletproof_payment_with_memo, resolve_recipient_destination};
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed};

/// Multi-recipient batch payout (`"dest1:4.50:Coffee,dest2:0.50:Tip"`), pre-validating total balance
/// and proving all `672B` Bulletproofs in parallel across CPU cores before pipelining over 1 socket!
pub fn cli_send_multi_payout(
    wallet_path: &WalletFile,
    batch_spec: &str,
    node_addr: SocketAddr,
) -> io::Result<Vec<(String, Amount, Hash32, u16)>> {
    let mut legs: Vec<(String, Amount, String)> = Vec::new();
    for item in batch_spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut parts = item.splitn(3, ':');
        let dest = parts.next().unwrap_or("").trim();
        let amt_s = parts.next().unwrap_or("").trim();
        let note = parts.next().unwrap_or("").trim();
        let amt = parse_decimal_xcr(amt_s)
            .filter(|a| !a.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid leg `{item}` (expected `dest:amount_xcr[:memo]`)"),
                )
            })?;
        if dest.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty recipient in batch",
            ));
        }
        legs.push((dest.to_owned(), amt, note.to_owned()));
    }
    if legs.is_empty() || legs.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "batch must contain 1..=16 recipients",
        ));
    }

    let master = load_wallet_seed(wallet_path)?;
    let mut kp = xcr_sdk::pocket_keypair(&master);
    let from = kp.address();

    let NodeRpcResponse::PocketInfo {
        found: true,
        balance,
        nonce: base_nonce,
        ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetPocket { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket not registered on node",
        ));
    };

    let fee = Amount::from_bits(500);
    let mut total_needed = Amount::ZERO;
    for (_, amt, _) in &legs {
        total_needed = total_needed
            .checked_add(*amt)
            .and_then(|s| s.checked_add(fee))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "batch amount overflow"))?;
    }
    if balance < total_needed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "insufficient Pocket balance ({}) for total batch ({})",
                balance.format_symbolic(),
                total_needed.format_symbolic()
            ),
        ));
    }

    // Resolve every leg before proving anything, so one bad recipient fails the whole batch.
    let targets = legs
        .iter()
        .map(|(dest, amt, note)| {
            let (meta, _, _) = resolve_recipient_destination(Some(wallet_path), dest, node_addr)?;
            Ok((dest.clone(), meta, *amt, note.clone()))
        })
        .collect::<io::Result<Vec<_>>>()?;

    // The new-recipient shield judges every leg before anything is signed: one leg it would
    // stop fails the whole batch, and nothing is sent.
    let private_addresses: Vec<String> =
        targets.iter().map(|(_, meta, ..)| meta.to_uri()).collect();
    for ((dest, _, amt, _), private) in targets.iter().zip(&private_addresses) {
        crate::co_pilot::gate(
            &master,
            &crate::co_pilot::ShieldTo {
                text: Some(dest),
                private: Some(private),
                address: None,
            },
            *amt,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("batch leg `{dest}`: {e}")))?;
    }

    // Prove all N `672B` Bulletproofs in parallel across CPU cores!
    let proved: Vec<_> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(targets.len());
        for (idx, (dest, meta, amt, note)) in targets.into_iter().enumerate() {
            let seq_nonce = base_nonce + idx as u64;
            let m_copy = master;
            handles.push(s.spawn(move || {
                let eph_seed = domain_hash(
                    "XCR.CLI.BATCH_EPH.V1",
                    &[&m_copy, &seq_nonce.to_le_bytes(), dest.as_bytes()],
                )
                .0;
                // Recipients were parsed (and their ML-KEM keys checked) above.
                let (stealth_out, _kdf, memo_key) =
                    derive_stealth_output_with_memo_key(&meta, &eph_seed)
                        .expect("validated recipient meta-address");
                // From the per-output memo key, never from the published `kdf` (XCR-07).
                let gamma = Scalar::hash_from_parts(
                    "XCR.CLI.BP_GAMMA.V2",
                    &[&memo_key, &seq_nonce.to_le_bytes()],
                );
                let bp_seed =
                    domain_hash("XCR.CLI.BP_SEED.V2", &[&memo_key, &seq_nonce.to_le_bytes()]).0;
                let (vc, bp) = BulletproofRange64::prove(amt, gamma, 64, &bp_seed).unwrap();
                let enc_memo = seal_stealth_memo(&memo_key, &note);
                (
                    dest,
                    amt,
                    note,
                    seq_nonce,
                    stealth_out,
                    vc.to_bytes(),
                    bp.to_bytes(),
                    enc_memo,
                )
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    let mut receipts = Vec::with_capacity(proved.len());
    for (dest, amt, note, seq_nonce, stealth_out, vc_bytes, bp_bytes, enc_memo) in proved {
        let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc_bytes]);
        let kind = TransactionKind::FastTransfer {
            from,
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount: amt,
            fee,
            nonce: seq_nonce,
            commitment: commitment_hash,
            innocence_nullifier: None,
        };
        let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&crate::cli_chain(), &mut kp, &kind);
        let resp = ch.call(
            &NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    id: tx_id,
                    kind,
                    signature_bytes: sig_bytes,
                },
                value_commitment: vc_bytes,
                bulletproof_672: bp_bytes,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match resp {
            NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                ..
            } => {
                let _ = ch.call(
                    &NodeRpcRequest::AnnounceStealthOutputV2 {
                        one_time_address: stealth_out.one_time_address,
                        ephemeral_pub: stealth_out.ephemeral_pub,
                        view_tag: stealth_out.view_tag,
                        encrypted_memo: enc_memo,
                        kem_ciphertext: stealth_out.kem_ciphertext.clone(),
                    },
                    Duration::from_millis(2_500),
                );
                EncryptedActivityLog::append_and_persist(
                    &cli_sidecar_path(wallet_path, "history"),
                    &master,
                    "sent",
                    amt,
                    tx_id.to_hex(),
                    format!("{dest}: {note}"),
                );
                crate::co_pilot::remember_paid(&master, &crate::co_pilot::ShieldTo::text(&dest));
                receipts.push((dest, amt, tx_id, finality_latency_ms));
            }
            NodeRpcResponse::FastPayReceipt { message, .. } => {
                return Err(io::Error::other(format!(
                    "batch leg `{dest}` rejected: {message}"
                )));
            }
            other => {
                return Err(io::Error::other(format!("unexpected reply: {other:?}")));
            }
        }
    }
    Ok(receipts)
}

/// Generates `ways` equal-share `xcr:` invoice URIs + terminal QR codes for splitting a group tab.
pub fn cli_split_bill_invoices(
    wallet_path: &WalletFile,
    total_amount: Amount,
    ways: u64,
    memo: &str,
) -> io::Result<Vec<(u64, Amount, String)>> {
    if ways == 0 || ways > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ways must be 1..=32",
        ));
    }
    let (_, stealth_uri) = cli_stealth_address(wallet_path)?;
    let each_bits = total_amount.bits() / ways;
    let rem_bits = total_amount.bits() % ways;
    let mut out = Vec::with_capacity(ways as usize);
    for idx in 1..=ways {
        let share_bits = if idx == 1 {
            each_bits + rem_bits
        } else {
            each_bits
        };
        let amt = Amount::from_bits(share_bits);
        let inv = format!("SPLIT-{idx}of{ways}");
        let uri = PaymentRequestUri::new(&stealth_uri)
            .with_amount(amt)
            .with_invoice(inv)
            .with_memo(memo)
            .to_uri();
        out.push((idx, amt, uri));
    }
    Ok(out)
}

/// Manages pull-free recurring subscriptions stored AEAD-encrypted in `<wallet>.subs`.
pub fn cli_list_subscriptions(wallet_path: &WalletFile) -> io::Result<Vec<SubscriptionMandate>> {
    let seed = load_wallet_seed(wallet_path)?;
    let book = SubscriptionBook::load(&cli_sidecar_path(wallet_path, "subs"), &seed);
    Ok(book.mandates().to_vec())
}

pub fn cli_add_subscription(
    wallet_path: &WalletFile,
    label: &str,
    recipient: &str,
    amount: Amount,
    interval_secs: u64,
    now_unix: u64,
) -> io::Result<u64> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let id = book.add_mandate(label, recipient, amount, interval_secs, now_unix);
    book.save(&sub_path, &seed)?;
    Ok(id)
}

pub fn cli_cancel_subscription(wallet_path: &WalletFile, id: u64) -> io::Result<bool> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let ok = book.cancel(id);
    if ok {
        book.save(&sub_path, &seed)?;
    }
    Ok(ok)
}

pub fn cli_run_due_subscriptions(
    wallet_path: &WalletFile,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<Vec<(u64, String, Amount, Hash32)>> {
    let seed = load_wallet_seed(wallet_path)?;
    let sub_path = cli_sidecar_path(wallet_path, "subs");
    let mut book = SubscriptionBook::load(&sub_path, &seed);
    let due = book.due_mandates(now_unix);
    let mut paid = Vec::new();
    for m in due {
        let cycle_memo = format!(
            "SUB#{}: {} (Cycle #{})",
            m.id,
            m.label,
            m.completed_cycles + 1
        );
        if let Ok(NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        }) = cli_send_bulletproof_payment_with_memo(
            wallet_path,
            m.recipient.as_bytes(),
            m.amount,
            Amount::from_bits(500),
            &cycle_memo,
            node_addr,
        ) {
            book.mark_cycle_paid(m.id, now_unix);
            paid.push((m.id, m.label, m.amount, tx_id));
        }
    }
    if !paid.is_empty() {
        book.save(&sub_path, &seed)?;
    }
    Ok(paid)
}
