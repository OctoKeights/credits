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

//! Cold signing commands: prepare online, sign offline, broadcast; and claiming private
//! payments sent to a cold wallet the same way.

use xcr_cli::{
    ColdSignOutput, cli_cold_broadcast, cli_cold_claim_broadcast, cli_cold_claim_prepare,
    cli_cold_sign_offline, cli_export_view_key, cli_export_watch_pubkey_hex, cold_prepare,
    with_terminal_qr,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli export-pubkey`.
pub(crate) fn cmd_export_pubkey(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_watch_pubkey_hex(&wallet_path) {
        Ok((addr, hex66)) => {
            println!("Pocket Address      : {addr}");
            println!("Watch-Only Pubkey   : {hex66}");
        }
        Err(e) => fail(&format!("export-pubkey failed: {e}")),
    };
}

/// `xcr-cli cold-prepare`.
pub(crate) fn cmd_cold_prepare(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        amount_override,
        chips,
        recipient,
        memo,
        pubkey_hex,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        if pubkey_hex.trim().is_empty() {
            fail("pass `--pubkey <66-HEX>` from `export-pubkey`");
        }
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.COLD_ENT.V1", &[&os_ent]).0;
        let bundle = match cold_prepare(
            &pubkey_hex,
            &recipient,
            resolved_amount(),
            Amount::from_bits(500),
            &memo,
            ent,
            node_addr,
        ) {
            Ok(bundle) => bundle,
            Err(e) => fail(&format!("cold-prepare failed: {e}")),
        };
        if let Err(e) = bundle.save(&bundle_path) {
            fail(&format!("cold-prepare failed: {e}"));
        }
        println!(
            "Saved public Bulletproof bundle : {}",
            bundle_path.display()
        );
        println!(
            "Unsigned Air-Gap Payload        : {}\n",
            bundle.request_uri()
        );
        let parts = with_terminal_qr(bundle.request_qr_parts());
        let n = parts.len();
        println!(
            "Show these {n} QR codes to the offline device, in any order (`cold-sign --unsigned` also takes the parts as text). It checks who the payment goes to before it signs:"
        );
        for (i, (part, qr)) in parts.iter().enumerate() {
            println!("\n--- QR code {} of {n} ---", i + 1);
            println!("{qr}");
            println!("{part}");
        }
    }
}

/// Prints what the offline device signed and the reply to show the online device.
fn print_cold_sign_output(out: &ColdSignOutput) {
    println!("=== AIR-GAPPED OFFLINE SIGNER VERIFICATION (0 NETWORK SOCKETS) ===");
    for line in out.review.lines() {
        println!("{line}");
    }
    if let Some(u) = out.unsigned() {
        println!("Nonce        : {}", u.nonce);
    }
    println!("Signature    : hybrid Schnorr + ML-DSA-65 (quantum-safe)");
    println!("Signed Reply : {}\n", out.reply);
    let n = out.qr_parts.len();
    println!(
        "Or show these {n} QR codes to the watch-only device, in any order (its broadcast command also takes the parts as text):"
    );
    for (i, (part, qr)) in out.qr_parts.iter().enumerate() {
        println!("\n--- QR code {} of {n} ---", i + 1);
        println!("{qr}");
        println!("{part}");
    }
}

/// `xcr-cli cold-sign`.
pub(crate) fn cmd_cold_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        unsigned_uri,
        ..
    } = opts.clone();
    {
        if unsigned_uri.trim().is_empty() {
            fail(
                "pass `--unsigned \"xcrunsigned2_...\"` (the whole request, or its xcrpart1_ QR parts; claim requests too)",
            );
        }
        match cli_cold_sign_offline(&wallet_path, &unsigned_uri) {
            Ok(out) => print_cold_sign_output(&out),
            Err(e) => fail(&format!("cold-sign failed: {e}")),
        }
    }
}

/// `xcr-cli cold-broadcast`.
pub(crate) fn cmd_cold_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        signed_uri,
        ..
    } = opts.clone();
    {
        if signed_uri.trim().is_empty() {
            fail("pass `--signed \"xcrsigned2_...\"` (the whole reply, or its xcrpart1_ QR parts)");
        }
        match cli_cold_broadcast(&bundle_path, &signed_uri, node_addr) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                new_state_root,
                message,
                ..
            }) => {
                println!("Air-Gapped Tx Accepted : {accepted} ({message})");
                println!("Tx ID                  : {tx_id}");
                println!("1-RTT WAN Latency      : {finality_latency_ms} ms");
                println!("New WAL State Root     : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("cold-broadcast failed: {e}")),
        }
    }
}

/// `xcr-cli export-view-key`.
pub(crate) fn cmd_export_view_key(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_view_key(&wallet_path) {
        Ok(view_key) => {
            println!("View Key            : {view_key}");
            println!(
                "Give it only to your own watch-only device: it finds your private payments so they can be claimed, and can't spend or claim anything, but it shows which payments are yours."
            );
        }
        Err(e) => fail(&format!("export-view-key failed: {e}")),
    };
}

/// `xcr-cli cold-claim-prepare`.
pub(crate) fn cmd_cold_claim_prepare(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        viewing_key,
        pubkey_hex,
        ..
    } = opts.clone();
    if viewing_key.trim().is_empty() || pubkey_hex.trim().is_empty() {
        fail(
            "pass `--viewing-key <xcrview1_...>` from `export-view-key` and `--pubkey <66-HEX>` from `export-pubkey`",
        );
    }
    let prepared = match cli_cold_claim_prepare(&viewing_key, &pubkey_hex, &bundle_path, node_addr)
    {
        Ok(prepared) => prepared,
        Err(e) => fail(&format!("cold-claim-prepare failed: {e}")),
    };
    println!("Scanned outputs : {}", prepared.scanned);
    println!("Your payments   : {}", prepared.found.len());
    for p in &prepared.found {
        println!(
            "  {} {}  {}",
            p.one_time_address,
            p.amount,
            p.memo.as_deref().unwrap_or("")
        );
    }
    let Some(bundle) = prepared.bundle else {
        println!("Nothing to claim.");
        return;
    };
    let claims = bundle.request.claims().len();
    println!(
        "Saved claim bundle : {} ({claims} payment(s) in this round)",
        bundle_path.display()
    );
    println!("Claim Request      : {}\n", bundle.request.to_uri());
    let parts = with_terminal_qr(bundle.request_qr_parts());
    let n = parts.len();
    println!("Show these {n} QR code(s) to the offline device (`cold-sign --unsigned`):");
    for (i, (part, qr)) in parts.iter().enumerate() {
        println!("\n--- QR code {} of {n} ---", i + 1);
        println!("{qr}");
        println!("{part}");
    }
}

/// `xcr-cli cold-claim-broadcast`.
pub(crate) fn cmd_cold_claim_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        signed_uri,
        ..
    } = opts.clone();
    if signed_uri.trim().is_empty() {
        fail("pass `--signed \"xcrclaimsig1_...\"` (the whole reply, or its xcrpart1_ QR parts)");
    }
    match cli_cold_claim_broadcast(&bundle_path, &signed_uri, node_addr) {
        Ok(outcomes) => {
            for o in outcomes {
                println!(
                    "{} claimed: {} {} ({}); Pocket balance {}",
                    o.one_time_address, o.accepted, o.claimed, o.message, o.new_pocket_balance
                );
            }
        }
        Err(e) => fail(&format!("cold-claim-broadcast failed: {e}")),
    }
}
