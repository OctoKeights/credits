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

//! Hash-locked payments, payment channels, digital checks and swap offers.

use xcr_cli::{
    cli_check_cancel, cli_check_cash, cli_check_issue, cli_check_status, cli_generate_htlc_secret,
    cli_htlc_claim, cli_htlc_list, cli_htlc_lock, cli_htlc_refund, cli_list_swap_offers,
    cli_paychan_close, cli_paychan_list, cli_paychan_open, cli_paychan_reclaim,
    cli_post_swap_offer,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli htlc-secret`.
pub(crate) fn cmd_htlc_secret(_opts: &CliOpts) {
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.HTLC_ENT.V1", &[&os_ent]).0;
        let (pre, hl) = cli_generate_htlc_secret(ent);
        println!("HTLC Secret Preimage (32B): {pre}");
        println!("SHA-256 Hashlock     (32B): {hl}");
    }
}

/// `xcr-cli htlc-lock`.
pub(crate) fn cmd_htlc_lock(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        hashlock_hex,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.HTLC_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_htlc_lock(
            &wallet_path,
            &recipient,
            resolved_amount(),
            &hashlock_hex,
            exp,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("HTLC Accepted  : {accepted} ({message})");
                println!("Escrow ID      : {contract_id}");
                println!("Locked Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("htlc-lock failed: {e}")),
        }
    }
}

/// `xcr-cli htlc-claim`.
pub(crate) fn cmd_htlc_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        preimage_hex,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_htlc_claim(&contract_id_hex, &preimage_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HTLC Claimed   : {accepted} ({message})");
            println!("Escrow ID      : {contract_id}");
            println!("Credited       : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("htlc-claim failed: {e}")),
    };
}

/// `xcr-cli htlc-refund`.
pub(crate) fn cmd_htlc_refund(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_htlc_refund(&contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HTLC Refunded  : {accepted} ({message})");
            println!("Escrow ID      : {contract_id}");
            println!("Refunded       : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("htlc-refund failed: {e}")),
    };
}

/// `xcr-cli htlc-list`.
pub(crate) fn cmd_htlc_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_htlc_list(node_addr) {
        Ok(list) => {
            println!("On-Chain HTLC Escrows ({} entries):", list.len());
            for (id, snd, rcv, amt, hl, exp, st, pre) in list {
                let st_lbl = match st {
                    0 => "OPEN",
                    1 => "CLAIMED",
                    _ => "REFUNDED",
                };
                let pre_str = pre
                    .map(|p| format!(" | preimage={}", xcr_types::Hash32(p)))
                    .unwrap_or_default();
                println!(
                    "  [{st_lbl:<8}] id={id} | {} | {snd} -> {rcv} | hashlock={hl} | exp={exp}{pre_str}",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("htlc-list failed: {e}")),
    };
}

/// `xcr-cli channel-open`.
pub(crate) fn cmd_channel_open(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CHAN_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_paychan_open(
            &wallet_path,
            &recipient,
            resolved_amount(),
            exp,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("PayChan Opened : {accepted} ({message})");
                println!("Channel ID     : {contract_id}");
                println!("Deposit Cap    : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("channel-open failed: {e}")),
        }
    }
}

/// `xcr-cli channel-close`.
pub(crate) fn cmd_channel_close(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        voucher_uri,
        ..
    } = opts.clone();
    match cli_paychan_close(&voucher_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("PayChan Closed : {accepted} ({message})");
            println!("Channel ID     : {contract_id}");
            println!("Settled Total  : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("channel-close failed: {e}")),
    };
}

/// `xcr-cli channel-reclaim`: the payer takes back what an expired channel still holds.
pub(crate) fn cmd_channel_reclaim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_paychan_reclaim(&wallet_path, &contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            message,
            ..
        }) => {
            println!("PayChan Reclaim: {accepted} ({message})");
            println!("Channel ID     : {contract_id}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("channel-reclaim failed: {e}")),
    };
}

/// `xcr-cli channel-list`.
pub(crate) fn cmd_channel_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_paychan_list(node_addr) {
        Ok(list) => {
            println!("Streaming Payment Channels ({} entries):", list.len());
            for (cid, payer, _, payee, dep, exp, closed, settled) in list {
                let st = if closed { "CLOSED" } else { "OPEN" };
                println!(
                    "  [{st:<6}] id={cid} | deposit={} | settled={} | {payer} -> {payee} | exp={exp}",
                    dep.format_symbolic(),
                    settled.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("channel-list failed: {e}")),
    };
}

/// `xcr-cli check-issue`.
pub(crate) fn cmd_check_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        recipient,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.CHK_SALT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_check_issue(
            &wallet_path,
            &recipient,
            resolved_amount(),
            exp,
            salt,
            node_addr,
        ) {
            Ok((id, uri)) => {
                println!("Check ID       : {id}");
                println!("Authorized Max : {}", resolved_amount().format_symbolic());
                println!("Signed Check   : {uri}");
            }
            Err(e) => fail(&format!("check-issue failed: {e}")),
        }
    }
}

/// `xcr-cli check-cash`.
pub(crate) fn cmd_check_cash(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        check_uri,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_check_cash(&wallet_path, &check_uri, resolved_amount(), node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                amount,
                new_state_root,
                message,
            }) => {
                println!("Check Cashed   : {accepted} ({message})");
                println!("Check ID       : {contract_id}");
                println!("Cashed Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("check-cash failed: {e}")),
        }
    }
}

/// `xcr-cli check-status`: whether a plain or metered cheque was cashed or cancelled.
pub(crate) fn cmd_check_status(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_check_status(&contract_id_hex, node_addr) {
        Ok(status) => println!(
            "Check Status   : {}",
            match status {
                xcr_sdk::checks::CHECK_STATUS_CASHED => "cashed",
                xcr_sdk::checks::CHECK_STATUS_CANCELLED => "cancelled by the drawer",
                _ => "neither cashed nor cancelled",
            }
        ),
        Err(e) => fail(&format!("check-status failed: {e}")),
    }
}

/// `xcr-cli check-cancel`.
pub(crate) fn cmd_check_cancel(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        check_uri,
        ..
    } = opts.clone();
    match cli_check_cancel(&wallet_path, &check_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Check Revoked  : {accepted} ({message})");
            println!("Check ID       : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("check-cancel failed: {e}")),
    };
}

/// `xcr-cli offer-post`.
pub(crate) fn cmd_offer_post(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        hashlock_hex,
        timelock_secs,
        counter_asset,
        counter_amount,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_post_swap_offer(
            &wallet_path,
            resolved_amount(),
            &counter_asset,
            &counter_amount,
            &hashlock_hex,
            timelock_secs,
            exp,
            node_addr,
        ) {
            Ok((
                uri,
                NodeRpcResponse::ContractReceipt {
                    accepted, message, ..
                },
            )) => {
                println!("Swap Offer Posted: {accepted} ({message})");
                println!("Offer URI        : {uri}");
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("offer-post failed: {e}")),
        }
    }
}

/// `xcr-cli offer-list`.
pub(crate) fn cmd_offer_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_list_swap_offers(node_addr) {
        Ok(offers) => {
            println!(
                "Active P2P Atomic Swap Offers ({} signed intents):",
                offers.len()
            );
            for o in offers {
                println!(
                    "  offer={} | {} <-> {} {} | maker={} | hashlock={}",
                    o.offer_id,
                    o.xcr_amount.format_symbolic(),
                    o.counter_amount,
                    o.counter_asset,
                    o.maker_address,
                    o.hashlock
                );
            }
        }
        Err(e) => fail(&format!("offer-list failed: {e}")),
    };
}
