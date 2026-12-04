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

//! Each signing domain added before genesis is hashed in exactly one place in the workspace.
//! Every contract signing domain is one: each was given a new version when signatures were
//! bound to the network and its genesis (`xcr_crypto::chain_domain_hash`).
//!
//! A signature is only as narrow as its digest's domain. If a second function hashed under one
//! of these domains, a signature made for one purpose could be read as one for another. This
//! test reads every crate's sources and fails if one of the domains below appears in code more
//! than once, or anywhere outside `xcr-contracts`.

use std::fs;
use std::path::{Path, PathBuf};

/// The domains, and the file of `xcr-contracts/src` that owns each.
const DOMAINS: &[(&str, &str)] = &[
    (
        "XCR.CANCELLABLE_SEND.COPILOT_CANCEL.V2",
        "cancel_copilot.rs",
    ),
    (
        "XCR.CANCELLABLE_SEND.COPILOT_REGISTER.V2",
        "cancel_copilot.rs",
    ),
    ("XCR.CANCELLABLE_SEND.CANCEL.V2", "cancellable_sends.rs"),
    ("XCR.CANCELLABLE_SEND.CREATE.V2", "cancellable_sends.rs"),
    ("XCR.CHECK.CANCEL.V2", "checks.rs"),
    ("XCR.CHECK.CASH.V2", "checks.rs"),
    ("XCR.CHECK.ID.V2", "checks.rs"),
    ("XCR.CREDSCRIPT.LOCK.V2", "credscript.rs"),
    ("XCR.CREDSCRIPT.SPEND.V2", "credscript.rs"),
    ("XCR.DEED.ISSUE.V2", "deeds_and_endorsements.rs"),
    ("XCR.DEED.TRANSFER.V2", "deeds_and_endorsements.rs"),
    ("XCR.ENDORSE.ISSUE.V2", "deeds_and_endorsements.rs"),
    ("XCR.ENDORSE.REVOKE.V2", "deeds_and_endorsements.rs"),
    ("XCR.FREE_TRANSFER.V2", "free_transfers.rs"),
    ("XCR.POCKET.REGISTER.V1", "pocket_registration.rs"),
    ("XCR.GROUP_PLEDGE.CREATE.V3", "group_pledges.rs"),
    ("XCR.GROUP_PLEDGE.JOIN.V2", "group_pledges.rs"),
    ("XCR.GUARDIAN.REGISTER.V2", "guardian_keys.rs"),
    ("XCR.BURN_RECEIPT.FEE_SIGN.V3", "held_payments_and_drops.rs"),
    ("XCR.DROP.CLAIM.V2", "held_payments_and_drops.rs"),
    ("XCR.DROP.CLAIM_KEY.V1", "held_payments_and_drops.rs"),
    ("XCR.DROP.CREATE.V3", "held_payments_and_drops.rs"),
    ("XCR.DROP.RECLAIM.V1", "held_payments_and_drops.rs"),
    ("XCR.HELD_PAYMENT.CLAIM.V2", "held_payments_and_drops.rs"),
    ("XCR.HELD_PAYMENT.CREATE.V2", "held_payments_and_drops.rs"),
    ("XCR.HTLC.LOCK_MSG.V2", "htlc_offers.rs"),
    ("XCR.SWAP.OFFER_ID.V2", "htlc_offers.rs"),
    ("XCR.ACCOUNT.ESCAPE_ROOT_REGISTER.V2", "key_rotation.rs"),
    ("XCR.BUNDLE.V2", "lanes_and_bundles.rs"),
    ("XCR.LANE.ADVANCE.V2", "lanes_and_bundles.rs"),
    ("XCR.LANE.PAY.V3", "lanes_and_bundles.rs"),
    ("XCR.LANE.PAY.V4", "lanes_and_bundles.rs"),
    ("XCR.LEGACY.CANCEL_CLAIM.V2", "legacy_and_vault.rs"),
    ("XCR.LEGACY.HEARTBEAT_PING.V2", "legacy_and_vault.rs"),
    ("XCR.LEGACY.SET_POLICY.V2", "legacy_and_vault.rs"),
    ("XCR.VAULT.DEPOSIT.V2", "legacy_and_vault.rs"),
    ("XCR.VAULT.EMERGENCY_CANCEL.V2", "legacy_and_vault.rs"),
    ("XCR.VAULT.QUEUE_WITHDRAWAL.V2", "legacy_and_vault.rs"),
    ("XCR.COVERED_FEE.V2", "limited_keys.rs"),
    ("XCR.LIMITED_KEY.ADJUST.V2", "limited_keys.rs"),
    ("XCR.LIMITED_KEY.GRANT_ID.V2", "limited_keys.rs"),
    ("XCR.LIMITED_KEY.REVOKE.V2", "limited_keys.rs"),
    ("XCR.LIMITED_KEY.SPEND.V2", "limited_keys.rs"),
    ("XCR.POOL.BEST_PRICE_SWAP.V2", "liquidity_pools.rs"),
    ("XCR.POOL.LIQUIDITY.V2", "liquidity_pools.rs"),
    ("XCR.CHECK.METERED.V2", "metered_checks.rs"),
    ("XCR.CHECK.METERED_CANCEL.V2", "metered_checks.rs"),
    ("XCR.CHECK.METERED_CASH.V2", "metered_checks.rs"),
    ("XCR.CHECK.METER_KEY.V1", "metered_checks.rs"),
    ("XCR.CHECK.METER_READING.V2", "metered_checks.rs"),
    (
        "XCR.GROUP_PLEDGE.MILESTONE_CREATE.V3",
        "milestone_pledges.rs",
    ),
    ("XCR.GROUP_PLEDGE.VETO.V2", "milestone_pledges.rs"),
    ("XCR.GROUP_PLEDGE.VETO_WITHDRAW.V2", "milestone_pledges.rs"),
    ("XCR.OFFLINE.ALLOWANCE.V2", "offline_allowance.rs"),
    ("XCR.OFFLINE.PAYMENT.V2", "offline_allowance.rs"),
    ("XCR.HANDLE.REGISTER.V2", "onchain_names.rs"),
    ("XCR.HANDLE.RELEASE.V1", "onchain_names.rs"),
    ("XCR.HANDLE.TRANSFER.V2", "onchain_names.rs"),
    ("XCR.ORDER_BOOK.CANCEL.V2", "order_book.rs"),
    ("XCR.ORDER_BOOK.CONVERTING_PAY.V2", "order_book.rs"),
    ("XCR.ORDER_BOOK.ORDER_ID.V2", "order_book.rs"),
    ("XCR.TOKEN.SEND_FEE_IN_TOKEN.V2", "order_book.rs"),
    ("XCR.PAYCHAN.OPEN_MSG.V2", "paychan.rs"),
    ("XCR.PAYCHAN.RECLAIM.V1", "paychan.rs"),
    ("XCR.PAYCHAN.SUBBIT_TICK.V2", "paychan.rs"),
    ("XCR.PAYCHAN.TICK.V2", "paychan.rs"),
    (
        "XCR.POCKET.DEPOSIT_FILTER.V2",
        "polls_and_deposit_filter.rs",
    ),
    ("XCR.POLL.CREATE.V2", "polls_and_deposit_filter.rs"),
    ("XCR.POLL.DELEGATE.V2", "polls_and_deposit_filter.rs"),
    ("XCR.POLL.VOTE.V2", "polls_and_deposit_filter.rs"),
    ("XCR.PRICE.LOCAL_CURRENCY_PAY.V2", "price_feeds.rs"),
    ("XCR.PRICE.REPORT.V2", "price_feeds.rs"),
    ("XCR.RESTRICTED_KEY.BIND.V3", "restricted_keys.rs"),
    ("XCR.RESTRICTED_KEY.BIND.V4", "restricted_keys.rs"),
    ("XCR.RESTRICTED_KEY.FEE_SIGN.V3", "restricted_keys.rs"),
    ("XCR.RESTRICTED_KEY.USE.V3", "restricted_keys.rs"),
    ("XCR.TOKEN.ISSUE_ID.V2", "tokens.rs"),
    ("XCR.TOKEN.SEND.V2", "tokens.rs"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n != "target") {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn each_new_domain_is_hashed_in_one_place() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    assert!(files.len() > 50, "the workspace sources were not found");
    let this_file = Path::new(file!()).file_name().expect("file name");
    for (domain, owner) in DOMAINS {
        let quoted = format!("\"{domain}\"");
        let mut uses = Vec::new();
        for file in &files {
            if file.file_name() == Some(this_file) {
                continue;
            }
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in text.lines().enumerate() {
                if !line.trim_start().starts_with("//") && line.contains(&quoted) {
                    uses.push(format!("{}:{}", file.display(), number + 1));
                }
            }
        }
        assert_eq!(uses.len(), 1, "{domain} is used at: {uses:?}");
        let expected = Path::new("xcr-contracts").join("src").join(owner);
        assert!(
            uses[0].contains(&*expected.to_string_lossy()),
            "{domain} is hashed in {} instead of {owner}",
            uses[0]
        );
    }
}

#[test]
fn no_new_domain_differs_from_another_only_by_case() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut all = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("read source file");
        for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for piece in line.split('"').skip(1).step_by(2) {
                if piece.starts_with("XCR.") && piece.contains(".V") {
                    all.push(piece.to_owned());
                }
            }
        }
    }
    for (domain, _) in DOMAINS {
        let same = all
            .iter()
            .filter(|d| d.eq_ignore_ascii_case(domain))
            .count();
        assert_eq!(same, 1, "{domain}");
    }
}
