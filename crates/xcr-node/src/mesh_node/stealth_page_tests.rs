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

use super::*;

/// Paging returns every unclaimed output exactly once, in address order, however many
/// there are. Nodes used to list only the first 32.
#[test]
fn stealth_pages_cover_every_unclaimed_output() {
    let dir = std::env::temp_dir().join(format!("xcr_stealth_pages_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let mut announcements = BTreeMap::new();
    for i in 0..150u32 {
        let addr = Address::from_bytes(domain_hash("TEST.STEALTH", &[&i.to_le_bytes()]).0);
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: domain_hash("TEST.TX", &[&i.to_le_bytes()]),
                sender: Address::from_bytes([0; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: addr,
                // Every tenth output is already claimed (zero) and must not be listed.
                stealth_amount: Amount::from_bits(u64::from(i % 10)),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
                epoch: xcr_types::EpochId(0),
            })
            .unwrap();
        announcements.insert(addr, ([1u8; 32], 7u8, vec![2u8; 4]));
    }
    let memos = BTreeMap::new();
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = stealth_output_page(&ledger, &announcements, &memos, after);
        assert!(page.len() <= xcr_net::STEALTH_OUTPUTS_PER_PAGE);
        let full = page.len() == xcr_net::STEALTH_OUTPUTS_PER_PAGE;
        after = page.last().map(|o| o.0);
        seen.extend(page.into_iter().map(|o| o.0));
        if !full {
            break;
        }
    }
    assert_eq!(seen.len(), 135);
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "in order, no repeats");
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-SAFE-09a: when a node starts, announcements and memos of claimed stealth outputs
/// are dropped and those of unclaimed outputs are kept, so the announcement cap never refills with
/// spent entries.
#[test]
fn start_up_drops_announcements_and_memos_of_claimed_stealth_outputs() {
    let dir = std::env::temp_dir().join(format!("xcr_stealth_prune_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    let addr = |i: u32| Address::from_bytes(domain_hash("TEST.PRUNE", &[&i.to_le_bytes()]).0);
    for (i, bits) in [(0u32, 5u64), (1, 0)] {
        ledger
            .append(WalRecord::RecordFastFinality {
                tx_id: domain_hash("TEST.PRUNE.TX", &[&i.to_le_bytes()]),
                sender: Address::from_bytes([0; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth: addr(i),
                stealth_amount: Amount::from_bits(bits),
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: None,
                epoch: xcr_types::EpochId(0),
            })
            .unwrap();
    }
    // 0 is unclaimed, 1 is claimed (zero), 2 was never seen by this ledger.
    let mut announcements = BTreeMap::new();
    let mut memos = BTreeMap::new();
    for i in 0..3 {
        announcements.insert(addr(i), ([1u8; 32], 7u8, vec![2u8; 4]));
        memos.insert(addr(i), vec![3u8; 8]);
    }
    super::startup::prune_spent_stealth_entries(&ledger, &mut announcements, &mut memos);
    assert_eq!(announcements.keys().copied().collect::<Vec<_>>(), [addr(0)]);
    assert_eq!(memos.keys().copied().collect::<Vec<_>>(), [addr(0)]);
    let _ = fs::remove_dir_all(&dir);
}
