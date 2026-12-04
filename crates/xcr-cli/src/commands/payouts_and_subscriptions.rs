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

//! Multi-payouts, split bills and subscriptions.

use xcr_cli::{
    cli_add_subscription, cli_cancel_subscription, cli_list_subscriptions,
    cli_run_due_subscriptions, cli_send_multi_payout, cli_split_bill_invoices,
};
use xcr_types::Amount;

use crate::{CliOpts, fail};

/// `xcr-cli pay-multi`.
pub(crate) fn cmd_pay_multi(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        batch_spec,
        ..
    } = opts.clone();
    {
        if batch_spec.trim().is_empty() {
            fail("pass `--batch \"dest1:4.50:Coffee,dest2:0.50:Tip\"`");
        }
        match cli_send_multi_payout(&wallet_path, &batch_spec, node_addr) {
            Ok(legs) => {
                println!("Batch Settled ({} recipients):", legs.len());
                for (idx, (dest, amt, tid, rtt)) in legs.iter().enumerate() {
                    println!(
                        "  {:>2}. {:<22} | {:<16} | {rtt:>3} ms | tx={tid}",
                        idx + 1,
                        dest,
                        amt.format_symbolic()
                    );
                }
            }
            Err(e) => fail(&format!("pay-multi failed: {e}")),
        }
    }
}

/// `xcr-cli split-bill`.
pub(crate) fn cmd_split_bill(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        memo,
        split_ways,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        match cli_split_bill_invoices(&wallet_path, resolved_amount(), split_ways, &memo) {
            Ok(items) => {
                println!(
                    "Split {} across {split_ways} shares:",
                    resolved_amount().format_symbolic()
                );
                for (idx, amt, uri) in items {
                    println!("  Share #{idx}: {} -> {uri}", amt.format_symbolic());
                }
            }
            Err(e) => fail(&format!("split-bill failed: {e}")),
        }
    }
}

/// `xcr-cli sub-add`.
pub(crate) fn cmd_sub_add(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        recipient,
        sub_label,
        sub_interval,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    match cli_add_subscription(
        &wallet_path,
        &sub_label,
        &recipient,
        resolved_amount(),
        sub_interval,
        now_unix,
    ) {
        Ok(id) => println!(
            "Created pull-free subscription #{id}: `{sub_label}` ({} every {sub_interval}s -> `{recipient}`). Cancel anytime with `sub-cancel --id {id}`.",
            resolved_amount().format_symbolic()
        ),
        Err(e) => fail(&format!("sub-add failed: {e}")),
    };
}

/// `xcr-cli sub-list`.
pub(crate) fn cmd_sub_list(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_list_subscriptions(&wallet_path) {
        Ok(list) => {
            println!("Pull-Free Subscriptions ({} mandates):", list.len());
            for m in list {
                let st = if m.active { "ACTIVE" } else { "CANCELLED" };
                println!(
                    "  #{:<2} [{:<9}] {:<18} | {} / {}s | paid={} cycles | to={}",
                    m.id,
                    st,
                    m.label,
                    m.amount.format_symbolic(),
                    m.interval_secs,
                    m.completed_cycles,
                    m.recipient
                );
            }
        }
        Err(e) => fail(&format!("sub-list failed: {e}")),
    };
}

/// `xcr-cli sub-cancel`.
pub(crate) fn cmd_sub_cancel(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        sub_id,
        ..
    } = opts.clone();
    match cli_cancel_subscription(&wallet_path, sub_id) {
        Ok(true) => {
            println!("Cancelled subscription #{sub_id} locally — merchant has zero pull authority.")
        }
        Ok(false) => fail(&format!("subscription #{sub_id} not found")),
        Err(e) => fail(&format!("sub-cancel failed: {e}")),
    };
}

/// `xcr-cli sub-run`.
pub(crate) fn cmd_sub_run(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        now_unix,
        ..
    } = opts.clone();
    match cli_run_due_subscriptions(&wallet_path, now_unix, node_addr) {
        Ok(paid) => {
            println!("Executed {} due subscription payment(s):", paid.len());
            for (id, lbl, amt, tid) in paid {
                println!(
                    "  [PAID SUB #{id}] {lbl} -> {} (tx={tid})",
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("sub-run failed: {e}")),
    };
}
