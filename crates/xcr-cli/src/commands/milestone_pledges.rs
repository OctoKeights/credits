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

//! `xcr-cli milestone-pledge-*`: a group pledge paid out in tranches that its backers can
//! veto. Backers join one with `group-pledge-join`, like any group pledge.

use xcr_cli::{
    MilestoneOutcome, cli_create_milestone_pledge, cli_list_milestone_pledges,
    cli_milestone_pledge_status, cli_veto_milestone_pledge, parse_tranches,
};
use xcr_crypto::domain_hash;
use xcr_net::NodeRpcResponse;
use xcr_types::Amount;

use crate::{CliOpts, fail};

const HOW_IT_SETTLES: &str = "Nobody has to close it. The network pays the first tranche when the goal is met, pays each later tranche at its time, and refunds everyone if the goal is missed by the deadline. Backers holding more than half of what was pledged can veto: what has not been released then goes back to all backers in proportion to what each pledged.";

fn fresh_salt(purpose: &str) -> [u8; 16] {
    let entropy = xcr_crypto::os_random_32();
    let hash = domain_hash(purpose, &[&entropy]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&hash[..16]);
    salt
}

/// `xcr-cli milestone-pledge-create --to <beneficiary> --label <title> --amount <goal>
/// --timelock-secs <seconds until the deadline> --tranche 2500@funded --tranche 3500@+30d
/// --tranche 4000@+90d`: opens a pledge released in the given tranches.
pub(crate) fn cmd_milestone_pledge_create(opts: &CliOpts) {
    let Some(goal) = opts.amount_override else {
        fail("milestone-pledge-create needs --amount <the goal, in XCR>");
    };
    let deadline = opts.now_unix.saturating_add(opts.timelock_secs);
    let tranches = match parse_tranches(&opts.tranche_specs, deadline) {
        Ok(tranches) => tranches,
        Err(e) => fail(&format!("milestone-pledge-create failed: {e}")),
    };
    match cli_create_milestone_pledge(
        &opts.wallet_path,
        &opts.recipient,
        &opts.sub_label,
        goal,
        deadline,
        &tranches,
        fresh_salt("XCR.CLI.MILESTONE_NEW.V1"),
        opts.node_addr,
    ) {
        Ok((
            id,
            NodeRpcResponse::ContractReceipt {
                accepted,
                new_state_root,
                message,
                ..
            },
        )) => {
            println!("GroupPledge Open  : {accepted} ({message})");
            println!("GroupPledge ID    : {id}");
            println!("Goal              : {}", goal.format_symbolic());
            println!("Deadline (unix)   : {deadline}");
            for (index, tranche) in tranches.iter().enumerate() {
                let when = if tranche.unlock_unix == 0 {
                    "when funded".to_owned()
                } else {
                    format!("from unix {}", tranche.unlock_unix)
                };
                println!(
                    "Tranche {}         : {}.{:02}% {when}",
                    index + 1,
                    tranche.share_bps / 100,
                    tranche.share_bps % 100
                );
            }
            println!("WAL State Root : {new_state_root}");
            println!("{HOW_IT_SETTLES}");
        }
        Ok((_, other)) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("milestone-pledge-create failed: {e}")),
    }
}

/// `xcr-cli milestone-pledge-show --group-pledge-id <id>`: the schedule, what has been
/// released, the vetoes, and what a veto would refund. With a wallet, also what that wallet
/// pledged and would get back.
pub(crate) fn cmd_milestone_pledge_show(opts: &CliOpts) {
    let wallet = opts.wallet_path.exists().then_some(&opts.wallet_path);
    let view = match cli_milestone_pledge_status(wallet, &opts.contract_id_hex, opts.node_addr) {
        Ok(Some(view)) => view,
        Ok(None) => fail(
            "milestone-pledge-show: the node holds no milestone pledge with that id (it may be a plain group pledge, or one that finished more than a month ago)",
        ),
        Err(e) => fail(&format!("milestone-pledge-show failed: {e}")),
    };
    println!("GroupPledge ID    : {}", view.id);
    println!("Title             : {}", view.title);
    println!("Status            : {}", view.outcome.label());
    println!("Beneficiary       : {}", view.beneficiary);
    println!("Goal              : {}", view.goal.format_symbolic());
    println!("Pledged           : {}", view.pledged.format_symbolic());
    println!("Backers           : {}", view.backers);
    println!("Deadline (unix)   : {}", view.deadline_unix);
    for (index, tranche) in view.tranches.iter().enumerate() {
        let when = if tranche.unlock_unix == 0 {
            "when funded".to_owned()
        } else {
            format!("from unix {}", tranche.unlock_unix)
        };
        println!(
            "Tranche {}         : {}.{:02}% = {} {when} [{}]",
            index + 1,
            tranche.share_bps / 100,
            tranche.share_bps % 100,
            tranche.amount.format_symbolic(),
            if tranche.released {
                "released"
            } else {
                "not released"
            }
        );
    }
    println!("Released          : {}", view.released.format_symbolic());
    println!("Still Held        : {}", view.held.format_symbolic());
    println!(
        "Veto Weight       : {} from {} backer(s); it passes above {}",
        view.veto_weight.format_symbolic(),
        view.vetoes,
        view.veto_needs_more_than().format_symbolic()
    );
    if view.outcome == MilestoneOutcome::Funded {
        println!(
            "A Veto Would Refund: {} to the backers",
            view.veto_refund.format_symbolic()
        );
    }
    if view.my_pledge > Amount::ZERO {
        println!("Your Pledge       : {}", view.my_pledge.format_symbolic());
        println!(
            "Your Veto         : {}",
            if view.my_veto { "yes" } else { "no" }
        );
        if view.outcome == MilestoneOutcome::Funded {
            println!(
                "Your Veto Refund  : {}",
                view.my_veto_refund.format_symbolic()
            );
        }
        if view.my_owed > Amount::ZERO {
            println!(
                "Held For You      : {} (paid at the next seal at which your Pocket exists)",
                view.my_owed.format_symbolic()
            );
        }
    }
}

/// `xcr-cli milestone-pledge-list`: the milestone pledges this wallet created, receives or
/// backs, as the node holds them.
pub(crate) fn cmd_milestone_pledge_list(opts: &CliOpts) {
    let (list, truncated) = match cli_list_milestone_pledges(&opts.wallet_path, opts.node_addr) {
        Ok(found) => found,
        Err(e) => fail(&format!("milestone-pledge-list failed: {e}")),
    };
    if list.is_empty() {
        println!("Milestone Pledges : none");
    }
    for p in &list {
        let mut roles = Vec::new();
        if p.is_creator {
            roles.push("created");
        }
        if p.is_beneficiary {
            roles.push("beneficiary");
        }
        if p.is_backer {
            roles.push("backed");
        }
        println!(
            "GroupPledge ID    : {} {} [{}] ({})",
            p.id,
            p.title,
            p.outcome.label(),
            roles.join(", ")
        );
    }
    if truncated {
        println!("More              : the node sent the first 64 only");
    }
}

/// `xcr-cli milestone-pledge-veto --group-pledge-id <id>`: a backer casts their veto on the
/// tranches not yet released.
pub(crate) fn cmd_milestone_pledge_veto(opts: &CliOpts) {
    veto_or_withdraw(opts, false);
}

/// `xcr-cli milestone-pledge-unveto --group-pledge-id <id>`: a backer withdraws their veto.
pub(crate) fn cmd_milestone_pledge_unveto(opts: &CliOpts) {
    veto_or_withdraw(opts, true);
}

fn veto_or_withdraw(opts: &CliOpts, withdraw: bool) {
    let name = if withdraw {
        "milestone-pledge-unveto"
    } else {
        "milestone-pledge-veto"
    };
    match cli_veto_milestone_pledge(
        &opts.wallet_path,
        &opts.contract_id_hex,
        withdraw,
        fresh_salt("XCR.CLI.MILESTONE_VETO.V1"),
        opts.node_addr,
    ) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            let label = if withdraw {
                "Veto Withdrawn    "
            } else {
                "Veto Recorded     "
            };
            println!("{label}: {accepted} ({message})");
            println!("GroupPledge ID    : {contract_id}");
            if amount > Amount::ZERO {
                println!("Refunded To Backers: {}", amount.format_symbolic());
            }
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {other:?}"),
        Err(e) => fail(&format!("{name} failed: {e}")),
    }
}
