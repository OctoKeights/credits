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

//! Held payments, drops and burns.

use xcr_cli::{
    cli_burn_with_receipt, cli_drop_claim, cli_drop_create, cli_drop_reclaim,
    cli_held_payment_claim, cli_held_payment_create,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli held-payment-create`.
pub(crate) fn cmd_held_payment_create(opts: &CliOpts) {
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
        let h = domain_hash("XCR.CLI.HELD_PAYMENT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_held_payment_create(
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
                println!("HeldPayment Open : {accepted} ({message})");
                println!("Claim ID       : {contract_id}");
                println!("Locked Amount  : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("held-payment-create failed: {e}")),
        }
    }
}

/// `xcr-cli held-payment-claim`.
pub(crate) fn cmd_held_payment_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    match cli_held_payment_claim(&wallet_path, &contract_id_hex, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("HeldPayment Swept: {accepted} ({message})");
            println!("Claim ID       : {contract_id}");
            println!("Credited Amount: {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("held-payment-claim failed: {e}")),
    };
}

/// `xcr-cli drop-create`.
pub(crate) fn cmd_drop_create(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        split_ways,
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
        let sec = domain_hash("XCR.CLI.DROP_SECRET.V1", &[&os_ent]).0;
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_drop_create(
            &wallet_path,
            resolved_amount(),
            split_ways as u16,
            sec,
            exp,
            node_addr,
        ) {
            Ok((
                uri,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    new_state_root,
                    message,
                    ..
                },
            )) => {
                println!("Drop created  : {accepted} ({message})");
                println!("Shareable Link : {uri}");
                println!("Drop ID        : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok((_, other)) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("drop-create failed: {e}")),
        }
    }
}

/// `xcr-cli drop-claim`.
pub(crate) fn cmd_drop_claim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        voucher_uri,
        ..
    } = opts.clone();
    match cli_drop_claim(&wallet_path, &voucher_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            amount,
            new_state_root,
            message,
            ..
        }) => {
            println!("Drop claimed  : {accepted} ({message})");
            println!("Claimed Share  : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("drop-claim failed: {e}")),
    };
}

/// `xcr-cli drop-reclaim`: the creator takes back an expired drop's unclaimed shares.
pub(crate) fn cmd_drop_reclaim(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        voucher_uri,
        ..
    } = opts.clone();
    match cli_drop_reclaim(&wallet_path, &voucher_uri, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            amount,
            new_state_root,
            message,
            ..
        }) => {
            println!("Drop reclaimed : {accepted} ({message})");
            println!("Returned       : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("drop-reclaim failed: {e}")),
    };
}

/// `xcr-cli burn-xcr`.
pub(crate) fn cmd_burn_xcr(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        memo,
        contract_id_hex,
        asset_supply,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let is_asset = cmd == "burn-token";
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BURN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let amt_u64 = if is_asset {
            asset_supply
        } else {
            resolved_amount().bits()
        };
        match cli_burn_with_receipt(
            &wallet_path,
            is_asset.then_some(contract_id_hex.as_str()),
            amt_u64,
            &memo,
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
                println!("Burn receipt   : {accepted} ({message})");
                println!("Burn Receipt ID: {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {other:?}"),
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}
