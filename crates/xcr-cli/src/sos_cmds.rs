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

//! `xcr-cli sos-*`: the silent guardian SOS.
//!
//! The owner sets it up from the real wallet, giving the duress PIN as well (`sos-enrol`,
//! `sos-fund`, `sos-sweep`, `sos-status`, `sos-threshold`, `sos-remove`, `sos-drill`). A guardian takes in the pack they
//! are sent (`sos-guard-add`) and runs `sos-watch` on a timer. Nothing here is run under
//! duress: a wallet opened with the duress PIN raises the alarm by itself from every command
//! that moves money, and these commands answer it exactly as they answer a wallet with no decoy.

use std::fs;

use xcr_cli::group_tabs::read_code_argument;
use xcr_cli::silent_sos::{
    SOS_COURIER_FLOAT, add_ward, courier_balance, decoy_seed_for_setup, describe_alert,
    enrol_guardian, fund_courier, guardian_book, kit, next_withdrawal_number, remove_guardian,
    remove_ward, send_drill, set_transfer_threshold, sos_cost, sos_guard_book_path, sos_kit_path,
    sweep_courier, watch,
};
use xcr_cli::vault_and_legacy_cli::fetch_vault_state;
use xcr_cli::{cli_sidecar_path, load_wallet_seed};

use super::{CliOpts, fail};

/// The decoy's seed, from the wallet password and `--duress-pin`.
fn decoy(opts: &CliOpts) -> [u8; 32] {
    let raw = std::fs::read(opts.wallet_path.path()).unwrap_or_default();
    let password = opts
        .wallet_path
        .passphrase_for(&raw)
        .unwrap_or_else(|e| fail(&format!("could not open the wallet: {e}")));
    decoy_seed_for_setup(&opts.wallet_path, password, &opts.duress_pin).unwrap_or_else(|e| fail(&e))
}

fn wallet_seed(opts: &CliOpts) -> [u8; 32] {
    load_wallet_seed(&opts.wallet_path)
        .unwrap_or_else(|e| fail(&format!("could not open the wallet: {e}")))
}

/// `xcr-cli sos-enrol --to <guardian's private address|@handle> --name <their name> --duress-pin <PIN> --out <file> [--as <your name>] [--tickets <1-32>] [--first-id <N>]`.
pub(crate) fn cmd_sos_enrol(opts: &CliOpts) {
    let decoy_seed = decoy(opts);
    let Some(out) = &opts.out_path else {
        fail("give --out <file>: the pack for the guardian is about 7 KB per cancellation");
    };
    let (meta, _, _) = xcr_cli::resolve_recipient_destination(
        Some(&opts.wallet_path),
        &opts.recipient,
        opts.node_addr,
    )
    .unwrap_or_else(|e| fail(&format!("--to: {e}")));
    let vault = xcr_sdk::pocket_keypair(&decoy_seed).address();
    let owner_name = if opts.member_name.trim().is_empty() {
        vault.short_hex()
    } else {
        opts.member_name.clone()
    };
    // Where their cancellations start: `--first-id`, or the number the vault itself gives.
    let first_id = if opts.sos_first_id == 0 {
        next_withdrawal_number(&decoy_seed, opts.node_addr).unwrap_or_else(|e| {
            fail(&format!(
                "{e} (`--first-id <N>` sets it by hand: 1 for a vault that has never queued a withdrawal)"
            ))
        })
    } else {
        opts.sos_first_id
    };
    match enrol_guardian(
        &sos_kit_path(&opts.wallet_path),
        &decoy_seed,
        &meta,
        &opts.group_name,
        &owner_name,
        first_id,
        opts.sos_tickets,
        opts.now_unix,
    ) {
        Ok(done) => {
            let mut text = done.pack_code;
            text.push('\n');
            fs::write(out, text)
                .unwrap_or_else(|e| fail(&format!("could not write {}: {e}", out.display())));
            let g = done.guardian;
            println!("Guardian       : {}", g.label);
            println!(
                "Decoy vault    : {}",
                xcr_sdk::hex_encode(done.vault_owner.as_bytes())
            );
            println!(
                "Can cancel     : withdrawals #{} to #{}",
                g.first_ticket,
                g.first_ticket + u64::from(g.tickets) - 1
            );
            println!("Pack           : written to {}", out.display());
            // Keep the courier able to pay for a few alarms; the real wallet pays for that.
            let count = kit(&sos_kit_path(&opts.wallet_path), &decoy_seed)
                .guardians
                .len();
            let low = courier_balance(&decoy_seed, opts.node_addr)
                .is_ok_and(|(_, held)| held < sos_cost(count.saturating_mul(2)));
            if low {
                let payer = wallet_seed(opts);
                match fund_courier(&payer, &decoy_seed, SOS_COURIER_FLOAT, opts.node_addr) {
                    Ok(held) => println!(
                        "Courier        : filled; holds {} to pay for SOS messages",
                        held.format_display()
                    ),
                    Err(e) => println!(
                        "Courier        : not filled ({e}) Run `xcr-cli sos-fund --duress-pin <PIN>`."
                    ),
                }
            }
            println!(
                "Next           : send them the file; they run `xcr-cli sos-guard-add --code @<file>`, then `sos-watch` on a timer. Try it with `sos-drill`."
            );
        }
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-status --duress-pin <PIN>`.
pub(crate) fn cmd_sos_status(opts: &CliOpts) {
    if opts.duress_pin.is_empty() {
        // The same line for every wallet: with guardians, without, or the decoy itself.
        println!("Silent SOS     : give --duress-pin <PIN> to see or change it");
        return;
    }
    let decoy_seed = decoy(opts);
    let kit = kit(&sos_kit_path(&opts.wallet_path), &decoy_seed);
    let vault = xcr_sdk::pocket_keypair(&decoy_seed).address();
    if kit.guardians.is_empty() {
        println!("Silent SOS     : off (no guardians)");
        return;
    }
    println!("Silent SOS     : on, {} guardian(s)", kit.guardians.len());
    println!("Decoy vault    : {}", xcr_sdk::hex_encode(vault.as_bytes()));
    println!(
        "Raised by      : any Safety Vault withdrawal, and any payment of {} or more, made with the duress PIN",
        kit.min_transfer.format_display()
    );
    let each = sos_cost(kit.guardians.len());
    match courier_balance(&decoy_seed, opts.node_addr) {
        Ok((_, held)) => {
            let alarms = held.bits() / each.bits().max(1);
            println!(
                "Courier        : holds {}, enough for {alarms} alarm(s) at {} each",
                held.format_display(),
                each.format_display()
            );
            if alarms < 2 {
                println!(
                    "Warning        : fill the courier with `xcr-cli sos-fund --duress-pin <PIN>`, or an SOS will be paid from the decoy's own balance, where it shows."
                );
            }
        }
        Err(e) => println!("Courier        : unknown ({e})"),
    }
    let newest_queued = fetch_vault_state(opts.node_addr, &vault)
        .ok()
        .and_then(|v| v.pending.iter().map(|(id, ..)| *id).max());
    for g in &kit.guardians {
        let last = g.first_ticket + u64::from(g.tickets) - 1;
        println!(
            "Guardian       : {} (can cancel withdrawals #{} to #{})",
            g.label, g.first_ticket, last
        );
        if newest_queued.is_some_and(|id| id >= last) {
            println!(
                "Warning        : the decoy vault has reached withdrawal #{last}. Remove {} and enrol them again with --first-id {}.",
                g.label,
                last + 1
            );
        }
    }
}

/// `xcr-cli sos-fund --duress-pin <PIN> [--amount <XCR>]`.
pub(crate) fn cmd_sos_fund(opts: &CliOpts) {
    let decoy_seed = decoy(opts);
    let payer = wallet_seed(opts);
    let amount = opts.amount_override.unwrap_or(SOS_COURIER_FLOAT);
    match fund_courier(&payer, &decoy_seed, amount, opts.node_addr) {
        Ok(held) => println!(
            "Courier        : holds {} to pay for SOS messages",
            held.format_display()
        ),
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-sweep --duress-pin <PIN>`.
pub(crate) fn cmd_sos_sweep(opts: &CliOpts) {
    let decoy_seed = decoy(opts);
    let mine = wallet_seed(opts);
    match sweep_courier(&decoy_seed, &mine, opts.node_addr) {
        Ok(back) => {
            println!("Returned       : {} to this wallet", back.format_display());
            println!(
                "Note           : the courier is empty. Until you fill it again (`sos-fund`), an SOS would be paid from the decoy's own balance, where it shows."
            );
        }
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-threshold --amount <XCR> --duress-pin <PIN>`.
pub(crate) fn cmd_sos_threshold(opts: &CliOpts) {
    let decoy_seed = decoy(opts);
    let Some(amount) = opts.amount_override else {
        fail("give --amount <XCR>: payments of at least this much raise the alarm (0: all)");
    };
    match set_transfer_threshold(&sos_kit_path(&opts.wallet_path), &decoy_seed, amount) {
        Ok(()) => println!(
            "Raised by      : payments of {} or more made with the duress PIN",
            amount.format_display()
        ),
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-remove --name <guardian's name> --duress-pin <PIN>`.
pub(crate) fn cmd_sos_remove(opts: &CliOpts) {
    let decoy_seed = decoy(opts);
    match remove_guardian(
        &sos_kit_path(&opts.wallet_path),
        &decoy_seed,
        &opts.group_name,
    ) {
        Ok(g) => {
            println!("Removed        : {}", g.label);
            println!(
                "Note           : they are no longer told, but the cancellations they hold (#{} to #{}) still work until the decoy vault has passed those numbers.",
                g.first_ticket,
                g.first_ticket + u64::from(g.tickets) - 1
            );
        }
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-drill --duress-pin <PIN>`.
pub(crate) fn cmd_sos_drill(opts: &CliOpts) {
    let decoy_seed = decoy(opts);
    match send_drill(
        &sos_kit_path(&opts.wallet_path),
        &decoy_seed,
        opts.now_unix,
        opts.node_addr,
    ) {
        Ok(sent) => {
            for (name, outcome) in sent {
                match outcome {
                    Ok(()) => println!("Drill sent     : {name}"),
                    Err(e) => println!("Drill failed   : {name} ({e})"),
                }
            }
            println!("Next           : each guardian's next `sos-watch` should report a drill.");
        }
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-guard-add --code <pack|@file> [--name <what to call them>]`.
pub(crate) fn cmd_sos_guard_add(opts: &CliOpts) {
    let seed = wallet_seed(opts);
    let code = read_code_argument(&opts.code_arg)
        .unwrap_or_else(|e| fail(&format!("could not read --code: {e}")));
    let label = Some(opts.group_name.as_str()).filter(|n| !n.trim().is_empty());
    match add_ward(
        &sos_guard_book_path(&opts.wallet_path),
        &seed,
        &code,
        label,
        opts.now_unix,
    ) {
        Ok(ward) => {
            println!("Now guarding   : {}", ward.label);
            println!(
                "Their vault    : {}",
                xcr_sdk::hex_encode(ward.owner().as_bytes())
            );
            println!(
                "You can cancel : {} withdrawal(s), on their SOS",
                ward.tickets.len()
            );
            println!("Next           : run `xcr-cli sos-watch` on a timer.");
        }
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-guard-list`.
pub(crate) fn cmd_sos_guard_list(opts: &CliOpts) {
    let seed = wallet_seed(opts);
    let book =
        guardian_book(&sos_guard_book_path(&opts.wallet_path), &seed).unwrap_or_else(|e| fail(&e));
    if book.wards.is_empty() {
        println!("You guard nobody's vault.");
    }
    for w in &book.wards {
        println!(
            "Guarding       : {} ({}, {} cancellation(s))",
            w.label,
            w.owner().short_hex(),
            w.tickets.len()
        );
    }
    for a in &book.alerts {
        let name = book
            .ward(&a.owner)
            .map_or_else(|| a.owner.short_hex(), |w| w.label.clone());
        println!("Alert          : {}", describe_alert(&name, a));
    }
}

/// `xcr-cli sos-guard-remove --name <their name>`.
pub(crate) fn cmd_sos_guard_remove(opts: &CliOpts) {
    let seed = wallet_seed(opts);
    match remove_ward(
        &sos_guard_book_path(&opts.wallet_path),
        &seed,
        &opts.group_name,
    ) {
        Ok(w) => println!("No longer guarding: {}", w.label),
        Err(e) => fail(&e),
    }
}

/// `xcr-cli sos-watch [--delay-secs <N>]`.
pub(crate) fn cmd_sos_watch(opts: &CliOpts) {
    let seed = wallet_seed(opts);
    let history = cli_sidecar_path(&opts.wallet_path, "history");
    match watch(
        &sos_guard_book_path(&opts.wallet_path),
        &seed,
        Some(&history),
        opts.sos_delay_secs,
        opts.now_unix,
        opts.node_addr,
    ) {
        Ok(report) => {
            for (name, alert) in &report.new_alerts {
                println!("New            : {}", describe_alert(name, alert));
            }
            for (name, alert) in &report.updated {
                println!("Update         : {}", describe_alert(name, alert));
            }
            for (name, alert, why) in &report.waiting {
                println!("Waiting        : {} ({why})", describe_alert(name, alert));
            }
            if report.forged > 0 {
                println!(
                    "Ignored        : {} note(s) shaped like an SOS but not from anyone you guard",
                    report.forged
                );
            }
            if report.out_of_date > 0 {
                println!(
                    "Ignored        : {} SOS dated too long ago or in the future",
                    report.out_of_date
                );
            }
            if report.new_alerts.is_empty()
                && report.updated.is_empty()
                && report.waiting.is_empty()
            {
                println!("No SOS. ({} note(s) read)", report.notes_read);
            }
        }
        Err(e) => fail(&e),
    }
}
