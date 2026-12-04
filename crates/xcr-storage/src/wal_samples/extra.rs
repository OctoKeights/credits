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

//! Samples beyond the three sizes of each kind: lists around the 255-item mark, every flag
//! and status, and records the decoder refuses.

use xcr_contracts::wire::SampleMode;

use super::accounts::*;
use super::contracts::*;
use super::{Maker, Sample};
use crate::archival::{ArchiveRecord, MAX_ARCHIVE_BATCH};
use crate::records::StoredDepositFilter;
use crate::wal_record::{MAX_NULLIFIERS_PER_RECORD, MAX_PQ_NOTE_BYTES, WalRecord};

/// Lists just below, at and above 255 items, where the count grows from one byte to five;
/// every flag combination of an offline allowance; every status of a cancellable send.
pub(super) fn edge_cases() -> Vec<Sample> {
    let mut out = Vec::new();
    let mut edge = |name: String, record: WalRecord| {
        out.push(Sample {
            name,
            mode: "edge",
            record,
        });
    };
    for n in [1usize, 254, 255, 256] {
        let mut m = Maker::new(50_000 + n as u64, SampleMode::Typical);
        edge(
            format!("SettleCheck.pockets{n}"),
            WalRecord::SettleCheck {
                check_id: m.hash(),
                pocket_updates: m.pockets(n),
                fee_burned: m.amt(),
                auto_onboard_pocket: None,
            },
        );
        edge(
            format!("UpsertOrderBook.orders{n}"),
            WalRecord::UpsertOrderBook {
                tx_id: m.hash(),
                order_updates: m.orders(n),
                asset_updates: vec![],
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertOrderBook.assets{n}"),
            WalRecord::UpsertOrderBook {
                tx_id: m.hash(),
                order_updates: vec![],
                asset_updates: m.assets(n),
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertLiquidityPool.lp{n}"),
            WalRecord::UpsertLiquidityPool {
                tx_id: m.hash(),
                pool: None,
                lp_updates: m.assets(n),
                order_updates: vec![],
                asset_updates: vec![],
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertGovOrShield.allowlist{n}"),
            WalRecord::UpsertGovOrShield {
                tx_id: m.hash(),
                poll: None,
                delegate_update: None,
                shield: Some(StoredDepositFilter {
                    owner: m.addr(),
                    min_deposit: m.amt(),
                    strict_allowlist_only: true,
                    allowlist: m.addrs(n),
                }),
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
        edge(
            format!("UpsertPqPool.nullifiers{n}"),
            WalRecord::UpsertPqPool {
                tx_id: m.hash(),
                nullifiers: m.hashes(n),
                notes: vec![],
                roots: vec![],
                frontier: vec![],
                new_pool_balance: m.amt(),
                pocket_updates: vec![],
                fee_burned: m.amt(),
            },
        );
    }
    {
        // A Pocket whose spare commitment is set, hot and archived.
        let mut m = Maker::new(62_000, SampleMode::Typical);
        let mut record = pocket(&mut m);
        if let WalRecord::UpsertPocket { state, .. } = &mut record {
            state.aux_commitment = m.hash();
        }
        edge("UpsertPocket.aux_set".to_string(), record);
        let mut record = archive_revive(&mut m);
        if let WalRecord::Archive(ArchiveRecord::Revive { leaf, .. }) = &mut record {
            leaf.aux_commitment = m.hash();
        }
        edge("Archive.Revive.aux_set".to_string(), record);
    }
    for flags in 0..4u8 {
        let mut m = Maker::new(60_000 + u64::from(flags), SampleMode::Typical);
        let mut record = offline_allowance(&mut m);
        if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut record {
            allowance.double_spent = flags & 1 != 0;
            allowance.closed = flags & 2 != 0;
        }
        edge(format!("UpsertOfflineAllowance.flags{flags}"), record);
    }
    for status in 0..3u8 {
        let mut m = Maker::new(61_000 + u64::from(status), SampleMode::Typical);
        let mut record = cancellable_send(&mut m);
        if let WalRecord::UpsertCancellableSend { send, .. } = &mut record {
            send.status = status;
        }
        edge(format!("UpsertCancellableSend.status{status}"), record);
    }
    out
}

/// Records whose bytes are pinned but which the decoder refuses: text or lists too long for
/// their length field (the encoder writes the largest length the field can hold, then every
/// byte), and values the decoder checks.
pub(crate) fn refused() -> Vec<Sample> {
    let mut out = Vec::new();
    let mut m = Maker::new(70_000, SampleMode::Typical);
    let mut push = |name: &str, record: WalRecord| {
        out.push(Sample {
            name: name.to_owned(),
            mode: "refused",
            record,
        });
    };
    let long_text = |m: &mut Maker, len: usize| m.s.text(len);

    let mut rec = token(&mut m);
    if let WalRecord::UpsertToken { asset, .. } = &mut rec {
        asset.as_mut().unwrap().ticker = long_text(&mut m, 300);
    }
    push("UpsertToken.ticker300", rec);

    let mut rec = handle(&mut m);
    if let WalRecord::UpsertHandle { handle, .. } = &mut rec {
        handle.stealth_uri = long_text(&mut m, 70_000);
    }
    push("UpsertHandle.uri70000", rec);
    let mut rec = handle(&mut m);
    if let WalRecord::UpsertHandle { handle, .. } = &mut rec {
        handle.name = long_text(&mut m, 2);
    }
    push("UpsertHandle.name2", rec);

    let mut rec = group_pledge(&mut m);
    if let WalRecord::UpsertGroupPledge { group_pledge, .. } = &mut rec {
        group_pledge.pledges = m.pockets(65_540);
    }
    push("UpsertGroupPledge.pledges65540", rec);

    let mut rec = gov_or_shield(&mut m);
    if let WalRecord::UpsertGovOrShield { poll, .. } = &mut rec {
        let poll = poll.as_mut().unwrap();
        poll.votes = (0..65_540).map(|_| (m.addr(), 1)).collect();
        poll.title = long_text(&mut m, 256);
    }
    push("UpsertGovOrShield.votes65540", rec);

    let mut rec = held_gift_or_burn(&mut m);
    if let WalRecord::UpsertHeldGiftOrBurn { drop_entry, .. } = &mut rec {
        drop_entry.as_mut().unwrap().claimants = m.addrs(65_540);
    }
    push("UpsertHeldGiftOrBurn.claimants65540", rec);

    let mut rec = pq_pool(&mut m);
    if let WalRecord::UpsertPqPool {
        notes, frontier, ..
    } = &mut rec
    {
        *notes = vec![m.s.bytes(70_000), m.s.bytes(MAX_PQ_NOTE_BYTES + 1)];
        *frontier = m.s.bytes(70_000);
    }
    push("UpsertPqPool.note70000", rec);
    let mut rec = pq_pool(&mut m);
    if let WalRecord::UpsertPqPool { notes, .. } = &mut rec {
        *notes = vec![vec![7]; 65_540];
    }
    push("UpsertPqPool.notes65540", rec);

    push(
        "RecordSpentNullifiers.over_limit",
        WalRecord::RecordSpentNullifiers {
            nullifiers: m.hashes(MAX_NULLIFIERS_PER_RECORD + 1),
        },
    );

    let mut rec = vault_state(&mut m);
    if let WalRecord::UpsertVaultState { vault, .. } = &mut rec {
        vault.pending = (0..65_540).map(|_| pending(&mut m)).collect();
    }
    push("UpsertVaultState.pending65540", rec);

    let mut rec = offline_allowance(&mut m);
    if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut rec {
        allowance.claims = claims(&mut m, 65_540);
    }
    push("UpsertOfflineAllowance.claims65540", rec);
    let mut rec = offline_allowance(&mut m);
    if let WalRecord::UpsertOfflineAllowance { allowance, .. } = &mut rec {
        allowance.claims.reverse();
        allowance.claims[0].status = 9;
    }
    push("UpsertOfflineAllowance.unsorted", rec);

    let mut rec = cancellable_send(&mut m);
    if let WalRecord::UpsertCancellableSend { send, .. } = &mut rec {
        send.status = 3;
    }
    push("UpsertCancellableSend.status3", rec);

    let mut rec = legacy_state(&mut m);
    if let WalRecord::UpsertLegacyState { state, .. } = &mut rec {
        let policy = state.policy.as_mut().unwrap();
        policy.allocations = (0..300).map(|_| allocation(&mut m, 1, false)).collect();
    }
    push("UpsertLegacyState.allocations300", rec);
    let mut rec = legacy_state(&mut m);
    if let WalRecord::UpsertLegacyState { state, .. } = &mut rec {
        let policy = state.policy.as_mut().unwrap();
        policy.allocations[0].kem_ciphertext = m.s.bytes(70_000);
        policy.allocations[1].kem_ciphertext = m.s.bytes(5);
    }
    push("UpsertLegacyState.kem70000", rec);
    let mut rec = legacy_state(&mut m);
    if let WalRecord::UpsertLegacyState { state, .. } = &mut rec {
        state.policy.as_mut().unwrap().allocations[0].share_bps += 1;
    }
    push("UpsertLegacyState.bps10001", rec);

    let mut rec = order_book(&mut m);
    if let WalRecord::UpsertOrderBook { order_updates, .. } = &mut rec {
        let order = &mut order_updates[0];
        (order.closed, order.is_sell_asset) = (false, false);
        (order.remaining_units, order.price_bits_per_unit) = (u64::MAX, 2);
    }
    push("UpsertOrderBook.bid_overflow", rec);

    push(
        "Archive.Archive.empty",
        WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: m.hash(),
            evict_key_bundles: false,
            addresses: vec![],
        }),
    );
    push(
        "Archive.Archive.over_limit",
        WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: m.hash(),
            evict_key_bundles: true,
            addresses: m.addrs(MAX_ARCHIVE_BATCH + 1),
        }),
    );
    push(
        "Archive.Snapshot.over_limit",
        WalRecord::Archive(ArchiveRecord::Snapshot {
            roots: (0..801).map(|_| (m.hash(), 1)).collect(),
            stubs: vec![],
        }),
    );
    out
}
