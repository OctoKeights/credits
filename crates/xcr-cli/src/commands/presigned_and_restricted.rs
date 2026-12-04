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

//! Presigned transfers, restricted keys and agent keys.

use xcr_cli::{
    TRADE_KEY_BAND_HELP, cli_bind_restricted_key, cli_bind_trade_key, cli_issue_limited_key,
    cli_presigned_broadcast, cli_presigned_prepare, cli_presigned_prepare_not_before,
    cli_restricted_key_poll_vote, cli_restricted_key_show, cli_restricted_key_trade,
    parse_restricted_key_role,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_sdk::{KEY_ROLE_TRADE_ONLY, TradeKeyBand};
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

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
        not_before_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    // With `--not-before <unix seconds>` the transfer is one no node accepts before that time.
    let prepared = match not_before_unix {
        Some(not_before) => cli_presigned_prepare_not_before(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            not_before,
            node_addr,
        ),
        None => cli_presigned_prepare(
            &wallet_path,
            &recipient,
            lane_id,
            resolved_amount(),
            node_addr,
        ),
    };
    match prepared {
        Ok(uri) => println!("Unsigned pre-signed transfer: {uri}"),
        Err(e) => fail(&format!("presigned-prepare failed: {e}")),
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

/// The limits of a trade-only key from the command line, or what to add if any are missing.
fn trade_band_from_args(opts: &CliOpts) -> TradeKeyBand {
    let band = opts.band_args;
    let asset_id = xcr_sdk::hex_decode(opts.counter_asset.trim())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .map(Hash32::from_bytes);
    let (Some(asset_id), Some(min_sell), Some(max_buy), Some(units_day)) = (
        asset_id,
        band.min_sell_bits,
        band.max_buy_bits,
        band.max_units_day,
    ) else {
        fail(TRADE_KEY_BAND_HELP)
    };
    // The command line's own orders carry the network's minimum fee, so by default the key
    // may pay that for an order, and a hundred of them a day.
    let max_fee = band.max_fee_bits.unwrap_or(MIN_BASE_FEE_BITS);
    TradeKeyBand {
        asset_id,
        min_sell_price_bits: min_sell,
        max_buy_price_bits: max_buy,
        max_units_per_order: band.max_units_order,
        max_units_per_day: units_day,
        max_fee_bits_per_order: max_fee,
        max_fee_bits_per_day: band
            .max_fee_bits_day
            .unwrap_or_else(|| max_fee.saturating_mul(100)),
    }
}

/// `xcr-cli restricted-key-bind`. `--role trade` takes the key's limits: `--asset`,
/// `--min-sell-bits`, `--max-buy-bits`, `--max-units-day`, and optionally `--max-units-order`,
/// `--max-fee-bits` and `--max-fee-bits-day`.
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
        let bound = match parse_restricted_key_role(&role_arg) {
            Ok(KEY_ROLE_TRADE_ONLY) => cli_bind_trade_key(
                &wallet_path,
                &pubkey_hex,
                &trade_band_from_args(opts),
                salt,
                node_addr,
            ),
            _ => cli_bind_restricted_key(&wallet_path, &pubkey_hex, &role_arg, salt, node_addr),
        };
        match bound {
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

/// `xcr-cli restricted-key-trade --owner <owner> --asset <token id> --sell|--buy --units N
/// --price-bits N`: places an order for the owner with a trade-only key (this wallet). The
/// network accepts it only inside the limits the owner bound the key with.
pub(crate) fn cmd_restricted_key_trade(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        owner_arg,
        counter_asset,
        dex_sell,
        price_bits,
        units_arg,
        ..
    } = opts.clone();
    let Some(units) = units_arg else {
        fail(
            "restricted-key-trade needs --owner <owner>, --asset <token id>, --sell or --buy, \
             --units <N> and --price-bits <N>",
        )
    };
    let os_ent = xcr_crypto::os_random_32();
    let h = domain_hash("XCR.CLI.RESTRICTED_KEY_TRADE.V1", &[&os_ent]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[..16]);
    match cli_restricted_key_trade(
        &wallet_path,
        &owner_arg,
        &counter_asset,
        dex_sell,
        units,
        price_bits,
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
            println!("RestrictedKey Order: {accepted} ({message})");
            println!("Order ID       : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("restricted-key-trade failed: {e}")),
    }
}

/// `xcr-cli restricted-key-show --owner <owner>`: the restricted key this wallet holds for
/// the owner, as the network has it in force: its role, its limits, what it has used today and
/// the bind its orders and votes must be signed under.
pub(crate) fn cmd_restricted_key_show(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        owner_arg,
        ..
    } = opts.clone();
    match cli_restricted_key_show(&wallet_path, &owner_arg, node_addr) {
        Ok(None) => println!("RestrictedKey  : none in force for this wallet"),
        Ok(Some(info)) => {
            let role = match info.role {
                KEY_ROLE_TRADE_ONLY => "trade-only",
                _ => "poll-only",
            };
            println!("RestrictedKey  : {role}");
            println!("Bind ID        : {}", info.bind_id);
            if let Some(band) = info.band {
                println!("Asset          : {}", band.asset_id);
                println!("Min Sell Bits  : {}", band.min_sell_price_bits);
                println!("Max Buy Bits   : {}", band.max_buy_price_bits);
                match band.max_units_per_order {
                    Some(n) => println!("Units / Order  : {n}"),
                    None => println!("Units / Order  : no limit"),
                }
                println!(
                    "Units Today    : {} of {}",
                    info.units_today, band.max_units_per_day
                );
                println!(
                    "Fee Bits Today : {} of {} ({} per order)",
                    info.fee_bits_today, band.max_fee_bits_per_day, band.max_fee_bits_per_order
                );
            }
            println!("Day            : {}", info.day);
        }
        Err(e) => fail(&format!("restricted-key-show failed: {e}")),
    }
}
