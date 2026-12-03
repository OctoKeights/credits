// SPDX-License-Identifier: Apache-2.0

//! Presigned transfers, restricted keys and agent keys.

use xcr_cli::{
    cli_bind_restricted_key, cli_issue_limited_key, cli_presigned_broadcast, cli_presigned_prepare,
    cli_restricted_key_poll_vote,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli presigned-prepare`.
pub(crate) fn cmd_presigned_prepare(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        lane_id,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_presigned_prepare(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            node_addr,
        ) {
            Ok(uri) => println!("Unsigned pre-signed transfer: {uri}"),
            Err(e) => fail(&format!("presigned-prepare failed: {e}")),
        }
    }
}

/// `xcr-cli presigned-broadcast`.
pub(crate) fn cmd_presigned_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        unsigned_uri,
        signed_uri,
        ..
    } = opts.clone();
    match cli_presigned_broadcast(&unsigned_uri, &signed_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("Pre-signed transfer settled: {accepted} ({message})");
            println!("Paid Amount    : {}", amount.format_symbolic());
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("presigned-broadcast failed: {e}")),
    };
}

/// `xcr-cli restricted-key-bind`.
pub(crate) fn cmd_restricted_key_bind(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        pubkey_hex,
        role_arg,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.RESTRICTED_KEY_BIND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_bind_restricted_key(&wallet_path, &pubkey_hex, &role_arg, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("RestrictedKey Bound: {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("restricted-key-bind failed: {e}")),
        }
    }
}

/// `xcr-cli restricted-key-poll-vote`.
pub(crate) fn cmd_restricted_key_poll_vote(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        vote_choice,
        owner_arg,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.RESTRICTED_KEY_POLL_VOTE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_restricted_key_poll_vote(
            &wallet_path,
            &owner_arg,
            &contract_id_hex,
            &vote_choice,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("RestrictedKey Vote : {accepted} ({message})");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("restricted-key-poll-vote failed: {e}")),
        }
    }
}

pub(crate) fn cmd_agent_key(opts: &CliOpts) {
    let max_spend = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    let expiry = opts.now_unix.saturating_add(opts.timelock_secs.max(60));
    let allowed = if opts.recipient == "merchant-default" || opts.recipient.trim().is_empty() {
        None
    } else {
        Some(opts.recipient.as_str())
    };
    match cli_issue_limited_key(
        &opts.wallet_path,
        max_spend,
        allowed,
        expiry,
        xcr_crypto::os_random_32(),
        opts.node_addr,
    ) {
        Ok((session_id, uri)) => {
            println!("AI-Agent Scoped Pocket Key (HTTP 402 + MCP ready)");
            println!("Session ID     : {session_id}");
            println!("Max Cap        : {}", max_spend.format_symbolic());
            println!("Expires (unix) : {expiry}");
            println!("Grant URI      : {uri}");
        }
        Err(e) => fail(&format!("agent-key failed: {e}")),
    }
}
