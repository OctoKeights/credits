// SPDX-License-Identifier: Apache-2.0

//! Cold signing commands: prepare online, sign offline, broadcast.

use xcr_cli::{
    cli_cold_broadcast, cli_cold_prepare, cli_cold_sign_offline, cli_export_watch_pubkey_hex,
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
        match cli_cold_prepare(
            &pubkey_hex,
            &recipient,
            resolved_amount(),
            Amount::from_bits(500),
            &memo,
            ent,
            &bundle_path,
            node_addr,
        ) {
            Ok((u_uri, qr)) => {
                println!(
                    "Saved public Bulletproof bundle : {}",
                    bundle_path.display()
                );
                println!("Unsigned Air-Gap Payload        : {u_uri}\n");
                println!("{qr}");
            }
            Err(e) => fail(&format!("cold-prepare failed: {e}")),
        }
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
            fail("pass `--unsigned \"xcrunsigned1_...\"`");
        }
        match cli_cold_sign_offline(&wallet_path, &unsigned_uri) {
            Ok(out) => {
                let u = &out.unsigned;
                println!("=== AIR-GAPPED OFFLINE SIGNER VERIFICATION (0 NETWORK SOCKETS) ===");
                println!("From Pocket  : {}", u.from);
                println!("To Stealth   : {}", u.to_stealth);
                println!("Amount       : {}", u.amount.format_symbolic());
                println!("Fee          : {}", u.fee.format_symbolic());
                println!("Nonce        : {}", u.nonce);
                println!("Signature    : hybrid Schnorr + ML-DSA-65 (quantum-safe)");
                println!("Signed Reply : {}\n", out.reply);
                let n = out.qr_parts.len();
                println!(
                    "Or show these {n} QR codes to the watch-only device, in any order (`cold-broadcast --signed` also takes the parts as text):"
                );
                for (i, (part, qr)) in out.qr_parts.iter().enumerate() {
                    println!("\n--- QR code {} of {n} ---", i + 1);
                    println!("{qr}");
                    println!("{part}");
                }
            }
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
