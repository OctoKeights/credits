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

//! Quantum-safe shielded pool commands.

use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli pool-keys`.
pub(crate) fn cmd_pool_keys(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match xcr_cli::pq_wallet::cli_pool_keys(&wallet_path) {
        Ok((address, ivk, fvk)) => {
            println!("Shielded address (share to get paid privately):\n  {address}");
            println!("Incoming viewing key (sees payments received, cannot spend):\n  {ivk}");
            println!("Full viewing key (sees balance and history, cannot spend):\n  {fvk}");
        }
        Err(e) => fail(&format!("pool-keys failed: {e}")),
    };
}

/// `xcr-cli pool-balance`.
pub(crate) fn cmd_pool_balance(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        viewing_key,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    {
        let view = if cmd == "pool-audit" {
            xcr_cli::pq_wallet::cli_pool_audit(&viewing_key, node_addr)
        } else {
            xcr_cli::pq_wallet::cli_pool_scan(&wallet_path, node_addr)
        };
        match view {
            Ok(v) => {
                for (note, pos, spent) in &v.notes {
                    let state = match spent {
                        Some(true) => "spent",
                        Some(false) => "unspent",
                        None => "received",
                    };
                    println!(
                        "  note #{pos}: {} ({state}){}",
                        Amount::from_bits(note.value).format_symbolic(),
                        if note.memo.is_empty() {
                            String::new()
                        } else {
                            format!(" memo: {}", String::from_utf8_lossy(&note.memo))
                        }
                    );
                }
                if v.notes.iter().all(|(_, _, s)| s.is_some()) {
                    println!(
                        "Unspent  : {}",
                        Amount::from_bits(v.unspent_value()).format_symbolic()
                    );
                } else {
                    println!(
                        "Received : {}",
                        Amount::from_bits(v.received_value()).format_symbolic()
                    );
                }
                println!(
                    "Pool total: {} in {} notes",
                    v.pool_balance.format_symbolic(),
                    v.tree.len()
                );
            }
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// Why `pool-shield` can't work on `network` with this release, if it can't: no entry of the
/// network's rule table opens shielded-pool deposits (Mainnet until the external audit of the
/// pool's proof system). Said before anything is proven or sent. Once a release schedules the
/// opening, the node answers for the epoch it is at.
fn shield_refusal(network: xcr_consensus::NetworkProfile) -> Option<&'static str> {
    (!xcr_consensus::RuleSchedule::for_network(network).shielded_pool_deposits_scheduled())
        .then_some(xcr_consensus::SHIELDED_DEPOSITS_CLOSED)
}

/// `xcr-cli pool-shield`.
pub(crate) fn cmd_pool_shield(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        recipient,
        memo,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    {
        let Some(amount) = amount_override else {
            fail("pass --amount <XCR>");
        };
        let fee = Amount::from_bits(500);
        let result = match cmd {
            "pool-shield" => {
                if let Some(closed) = shield_refusal(xcr_cli::cli_network()) {
                    fail(&format!("pool-shield: {closed}"));
                }
                xcr_cli::pq_wallet::cli_pool_shield(&wallet_path, amount, fee, node_addr)
            }
            "pool-send" => xcr_cli::pq_wallet::cli_pool_send(
                &wallet_path,
                &recipient,
                amount,
                &memo,
                fee,
                node_addr,
            ),
            _ => xcr_cli::cli_resolve_pocket_address(&recipient, node_addr).and_then(|to| {
                xcr_cli::pq_wallet::cli_pool_unshield(&wallet_path, to, amount, fee, node_addr)
            }),
        };
        match result {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                message,
                ..
            }) => {
                println!("{message}");
                if cmd != "pool-shield" {
                    println!("Tx ID: {contract_id}");
                    println!(
                        "The recipient checks it with `xcr-cli pool-status --to {contract_id}`."
                    );
                }
            }
            // The node's own reason, as it gave it (for a deposit before the pool opens on this
            // network: `SHIELDED_DEPOSITS_CLOSED`).
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                fail(&format!("{cmd} refused: {message}"))
            }
            Ok(other) => fail(&format!("{cmd} refused: {other:?}")),
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli pool-status --to <TX_ID>`: where a private payment stands, and what it paid this
/// wallet (`docs/CONSENSUS_PONC.md` §4.3.1).
pub(crate) fn cmd_pool_status(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        ..
    } = opts.clone();
    let Some(tx_id) = xcr_cli::pq_wallet::parse_pool_tx_id(&recipient) else {
        fail("pass --to <TX_ID> (64 hex digits, as pool-send prints it)");
    };
    match xcr_cli::pq_wallet::cli_pool_received(&wallet_path, tx_id, node_addr) {
        Ok((status, paid)) => {
            println!("State : {} (epoch {})", status.label(), status.epoch);
            match paid {
                Some(bits) if bits > 0 => println!(
                    "Paid to this wallet: {}{}",
                    Amount::from_bits(bits).format_symbolic(),
                    if status.state == xcr_net::POOL_SPEND_SETTLED {
                        ""
                    } else {
                        " (spendable after the next seal)"
                    }
                ),
                Some(_) => println!("Nothing in it is for this wallet."),
                None => {}
            }
        }
        Err(e) => fail(&format!("pool-status failed: {e}")),
    }
}

/// `xcr-cli pool-target [--amount <XCR>]`: the private balance auto-shield tops up to
/// (`docs/ZK_COMPLIANCE.md` §2). Without `--amount` it shows the target; 0 turns auto-shield
/// off.
pub(crate) fn cmd_pool_target(opts: &CliOpts) {
    use xcr_cli::private_default::{load_pool_target, save_pool_target};
    let wallet_path = &opts.wallet_path;
    if let Some(target) = opts.amount_override
        && let Err(e) = save_pool_target(wallet_path, target)
    {
        fail(&format!("pool-target failed: {e}"));
    }
    match load_pool_target(wallet_path) {
        Ok(Some(t)) if t.is_zero() => println!("Auto-shield: off (target 0)"),
        Ok(Some(t)) => println!("Private balance target: {}", t.format_symbolic()),
        Ok(None) => println!("Private balance target: your Pocket's daily limit (the default)"),
        Err(e) => fail(&format!("pool-target failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::NetworkProfile;

    /// Proves CLAIM-PRIV-04: on Mainnet the wallet says shielded deposits open after the
    /// external audit before it proves or sends anything; on the practice network and a local devnet it goes ahead.
    #[test]
    fn pool_shield_says_deposits_open_after_the_audit_on_mainnet() {
        let said = shield_refusal(NetworkProfile::Mainnet).unwrap();
        assert!(said.starts_with("shielded deposits open after the external audit"));
        assert_eq!(said, xcr_consensus::SHIELDED_DEPOSITS_CLOSED);
        assert_eq!(shield_refusal(NetworkProfile::TestnetBeta), None);
        assert_eq!(shield_refusal(NetworkProfile::LocalDevnet), None);
    }
}
