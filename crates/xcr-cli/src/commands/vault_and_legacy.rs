// SPDX-License-Identifier: Apache-2.0

//! Safety vault and legacy (inheritance) commands.

use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

pub(crate) fn cmd_vault_deposit(opts: &CliOpts) {
    let amount = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    let tl_ms = if opts.timelock_secs == 3_600 {
        xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        opts.timelock_secs.saturating_mul(1_000)
    };
    match xcr_cli::vault_and_legacy_cli::cli_vault_deposit(
        &opts.wallet_path,
        amount,
        tl_ms,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Deposit : {accepted} ({message})");
            println!("Amount               : {}", amount.format_symbolic());
            println!("Tx ID                : {contract_id}");
            println!("State Root           : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-deposit failed: {e}")),
    }
}

pub(crate) fn cmd_vault_withdraw(opts: &CliOpts) {
    let amount = opts.amount_override.unwrap_or_else(|| {
        Amount::from_chips(opts.chips).unwrap_or_else(|| fail("amount overflow"))
    });
    match xcr_cli::vault_and_legacy_cli::cli_vault_withdraw(
        &opts.wallet_path,
        Some(&opts.recipient),
        amount,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Withdrawal Queued : {accepted} ({message})");
            println!("Tx ID                          : {contract_id}");
            println!("State Root                     : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-withdraw failed: {e}")),
    }
}

pub(crate) fn cmd_vault_cancel(opts: &CliOpts) {
    match xcr_cli::vault_and_legacy_cli::cli_vault_cancel(
        &opts.wallet_path,
        opts.sub_id,
        opts.use_guardian,
        opts.now_unix,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Safety Vault Emergency Cancel : {accepted} ({message})");
            println!("Tx ID                         : {contract_id}");
            println!("State Root                    : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("vault-cancel failed: {e}")),
    }
}

pub(crate) fn cmd_vault_status(opts: &CliOpts) {
    match xcr_cli::vault_and_legacy_cli::cli_vault_status(&opts.wallet_path, opts.node_addr) {
        Ok(info) => {
            println!("Owner Pocket         : {}", info.owner);
            println!("Safety Vault Balance : {}", info.balance.format_symbolic());
            println!("Timelock             : {} s", info.timelock_ms / 1_000);
            println!("WOTS+ Guardian Ready : {}", info.has_active_guardian);
            println!("Pending Withdrawals  : {}", info.pending.len());
            for (wid, dest, amt, unlock_ms) in &info.pending {
                let rem_s = unlock_ms.saturating_sub(info.now_ms) / 1_000;
                println!(
                    "  #{wid} -> {dest}: {} (unlocks in {rem_s}s)",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("vault-status failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_set(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-set failed loading wallet: {e}")));
    let raw_specs = if !opts.legacy_recipients.is_empty() {
        opts.legacy_recipients.join(";")
    } else {
        opts.batch_spec.clone()
    };
    let specs = xcr_cli::vault_and_legacy_cli::parse_legacy_recipient_specs(&raw_specs)
        .unwrap_or_else(|e| fail(&format!("legacy-set invalid recipients: {e}")));
    let policy = xcr_cli::vault_and_legacy_cli::build_legacy_policy_from_specs(
        &seed,
        Some(&opts.wallet_path),
        &specs,
        opts.inactivity_epochs,
        opts.grace_epochs,
        opts.deeds_recipient_index,
        opts.node_addr,
    )
    .unwrap_or_else(|e| fail(&format!("legacy-set failed building policy: {e}")));
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    match xcr_cli::vault_and_legacy_cli::set_legacy_policy_with_seed(
        &seed,
        Some(policy),
        fee,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Heartbeat Legacy Split Saved : {accepted} ({message})");
            println!(
                "Privacy Guarantee            : Beneficiaries cannot see or detect this plan while you are alive."
            );
            println!("Tx ID                        : {contract_id}");
            println!("State Root                   : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-set failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_clear(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-clear failed loading wallet: {e}")));
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    match xcr_cli::vault_and_legacy_cli::set_legacy_policy_with_seed(
        &seed,
        None,
        fee,
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Heartbeat Legacy Split Cleared : {accepted} ({message})");
            println!("Tx ID                          : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-clear failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_ping(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-ping failed loading wallet: {e}")));
    match xcr_cli::vault_and_legacy_cli::heartbeat_ping_with_seed(&seed, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Heartbeat Check-In : {accepted} ({message})");
            println!("Tx ID              : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-ping failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_begin_claim(opts: &CliOpts) {
    let target = xcr_cli::cli_resolve_pocket_address(&opts.owner_arg, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("pass `--owner <address>`: {e}")));
    match xcr_cli::vault_and_legacy_cli::begin_legacy_claim(target, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Begin Legacy Claim : {accepted} ({message})");
            println!("Tx ID              : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-begin-claim failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_cancel_claim(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-cancel-claim failed loading wallet: {e}")));
    let res = if opts.use_guardian {
        let dir = opts
            .wallet_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let net_tag = match xcr_cli::cli_network() {
            xcr_consensus::NetworkProfile::Mainnet => "mainnet",
            xcr_consensus::NetworkProfile::TestnetBeta => "practice",
            xcr_consensus::NetworkProfile::LocalDevnet => "devnet",
        };
        let ctx = xcr_cli::payments::PaymentsCtx {
            seed: Some(seed),
            node: opts.node_addr,
            dir,
            network: net_tag,
            now_unix: opts.now_unix,
        };
        xcr_cli::vault_and_legacy_cli::cancel_legacy_claim_with_seed(
            &seed,
            Some(&ctx),
            opts.node_addr,
        )
    } else {
        xcr_cli::vault_and_legacy_cli::cancel_legacy_claim_with_seed(&seed, None, opts.node_addr)
    };
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("Legacy Claim Vetoed : {accepted} ({message})");
            println!("Tx ID               : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-cancel-claim failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_finalize(opts: &CliOpts) {
    let target = xcr_cli::cli_resolve_pocket_address(&opts.owner_arg, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("pass `--owner <address>`: {e}")));
    match xcr_cli::vault_and_legacy_cli::finalize_legacy_distribution(target, opts.node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            message,
            ..
        }) => {
            println!("Finalize Legacy Distribution : {accepted} ({message})");
            println!(
                "Distributed Public XCR       : {}",
                amount.format_symbolic()
            );
            println!("Tx ID                        : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("legacy-finalize failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_status(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-status failed loading wallet: {e}")));
    let owner = xcr_sdk::pocket_keypair(&seed).address();
    match xcr_cli::vault_and_legacy_cli::fetch_legacy_owner_status(&owner, opts.node_addr) {
        Ok(st) => {
            println!("Owner Pocket        : {}", st.owner);
            println!("Active Plan         : {}", st.has_policy);
            println!("Recipients (blinded): {}", st.recipient_count);
            println!("Inactivity Window   : {} epochs", st.inactivity_epochs);
            println!("Live-Veto Grace     : {} epochs", st.grace_epochs);
            println!("Last Active Epoch   : {}", st.last_active_epoch);
            println!("Current Chain Epoch : {}", st.active_epoch);
            if let Some(started) = st.claim_started_epoch {
                println!(
                    "ALERT: Legacy claim is in grace (started epoch {started})! Run `xcr-cli legacy-cancel-claim` to veto."
                );
            }
            if let Some(fin) = st.finalized_epoch {
                println!("Finalized Epoch     : {fin}");
            }
        }
        Err(e) => fail(&format!("legacy-status failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_export_executor_card(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path).unwrap_or_else(|e| {
        fail(&format!(
            "legacy-export-executor-card failed loading wallet: {e}"
        ))
    });
    let (owner, key_uri) = xcr_cli::vault_and_legacy_cli::export_executor_card(&seed);
    println!("=== CREDITS 4.0 SHIELDED POOL EXECUTOR CARD (NO SPEND KEY) ===");
    println!("Owner Account     : {owner}");
    println!("Legacy Sweep Key  : {key_uri}");
    println!(
        "Note: This card CANNOT spend funds while you are alive. After your Legacy Split finalizes,"
    );
    println!(
        "anyone holding it can run `xcr-cli legacy-sweep-pool --owner {owner} --executor-key <KEY>`"
    );
    println!(
        "to sweep private shielded pool notes strictly into your on-chain beneficiary percentages."
    );
}

pub(crate) fn cmd_legacy_sweep_pool(opts: &CliOpts) {
    let target = xcr_cli::cli_resolve_pocket_address(&opts.owner_arg, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("pass `--owner <address>`: {e}")));
    let key_uri = if !opts.executor_key_uri.trim().is_empty() {
        opts.executor_key_uri.trim().to_owned()
    } else {
        opts.viewing_key.trim().to_owned()
    };
    if key_uri.is_empty() {
        fail("pass `--executor-key xcrlegacy1_...`");
    }
    match xcr_cli::vault_and_legacy_cli::sweep_legacy_pool(&key_uri, target, opts.node_addr) {
        Ok(batches) if batches.is_empty() => {
            println!("No unspent shielded notes remaining for {target}.");
        }
        Ok(batches) => {
            for (idx, (amt, resp)) in batches.iter().enumerate() {
                println!(
                    "Sweep Batch #{}: {} -> {resp:?}",
                    idx + 1,
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("legacy-sweep-pool failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_scan(opts: &CliOpts) {
    let seed = xcr_cli::load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("legacy-scan failed loading wallet: {e}")));
    match xcr_cli::vault_and_legacy_cli::scan_and_optionally_claim_finalized_legacies_with_seed(
        &seed,
        Some(&opts.wallet_path),
        true,
        opts.node_addr,
    ) {
        Ok(found) if found.is_empty() => {
            println!("No finalized Legacy gifts found for this wallet.");
        }
        Ok(found) => {
            for item in found {
                println!(
                    "From {} (finalized epoch {}, share {}.{:02}%):",
                    item.deceased_owner,
                    item.finalized_epoch,
                    item.share_bps / 100,
                    item.share_bps % 100
                );
                println!("  Stealth Destination : {}", item.one_time_address);
                println!(
                    "  Claimed Now         : {} ({})",
                    item.claimed,
                    item.claimed_amount.format_symbolic()
                );
                if !item.personal_note.is_empty() {
                    println!("  Personal Message    : \"{}\"", item.personal_note);
                }
            }
        }
        Err(e) => fail(&format!("legacy-scan failed: {e}")),
    }
}
