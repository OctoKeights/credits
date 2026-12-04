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

fn items(tag: u8, n: usize) -> Vec<SyncItem> {
    (0..n)
        .map(|i| SyncItem::FinalizedTx(Hash32::from_bytes([tag.wrapping_add(i as u8); 32])))
        .collect()
}

/// A joiner paging through one snapshot keeps getting that snapshot, page after page,
/// even though the ledger changes between every request.
#[test]
fn pinned_snapshot_survives_state_changes_between_pages() {
    let mut cache: SyncSnapshotCache<u32, Vec<SyncItem>> = SyncSnapshotCache::new(40);
    let t0 = Instant::now();
    let first = cache.serve(0, t0, || 1, || items(1, 100));
    assert!(first.restart);
    assert_eq!(first.id, 40);

    let mut builds = 0;
    for state in 2..50u32 {
        let page = cache.serve(
            first.id,
            t0 + Duration::from_millis(u64::from(state)),
            || state,
            || {
                builds += 1;
                items(9, 3)
            },
        );
        assert!(!page.restart);
        assert_eq!(page.id, first.id);
        assert_eq!(*page.items, items(1, 100));
    }
    assert_eq!(builds, 0, "serving a pinned snapshot never rebuilds");
}

/// New joiners share the latest snapshot while the state is unchanged, and get a new
/// one once it changes; a joiner whose snapshot was dropped is told to start over.
#[test]
fn new_joiners_share_or_rebuild_and_dropped_snapshots_restart() {
    let mut cache: SyncSnapshotCache<u32, Vec<SyncItem>> = SyncSnapshotCache::new(7);
    let t0 = Instant::now();
    let a = cache.serve(0, t0, || 1, || items(1, 5));
    let b = cache.serve(0, t0, || 1, || panic!("state unchanged, no rebuild"));
    assert_eq!((a.id, b.id), (7, 7));
    assert!(b.restart);

    let c = cache.serve(0, t0, || 2, || items(2, 5));
    assert_eq!(c.id, 8);
    assert_eq!(*c.items, items(2, 5));
    // The first joiner still pages through its own snapshot.
    assert_eq!(
        *cache.serve(7, t0, || 2, || unreachable!()).items,
        items(1, 5)
    );

    // An unknown or idle snapshot sends the joiner back to the latest, from index 0.
    let gone = cache.serve(999, t0, || 2, || unreachable!());
    assert_eq!((gone.id, gone.restart), (8, true));
    let later = t0 + SYNC_SNAPSHOT_IDLE + Duration::from_secs(1);
    let expired = cache.serve(7, later, || 2, || items(3, 2));
    assert!(expired.restart);
    assert_ne!(expired.id, 7);
    assert_eq!(*expired.items, items(3, 2));
}

/// No more than a few snapshots are kept, however many states joiners see.
#[test]
fn pinned_snapshots_are_bounded() {
    let mut cache: SyncSnapshotCache<u32, Vec<SyncItem>> = SyncSnapshotCache::new(1);
    let t0 = Instant::now();
    for state in 0..20u32 {
        let at = t0 + Duration::from_millis(u64::from(state));
        cache.serve(0, at, || state, || items(state as u8, 1));
    }
    assert_eq!(cache.pinned.len(), MAX_PINNED_SYNC_SNAPSHOTS);
    assert!(
        cache.pinned.contains_key(&20),
        "the newest snapshot is kept"
    );
}

fn digest_of(items: &[SyncItem]) -> Hash32 {
    let mut digest = SnapshotDigest::new();
    for item in items {
        digest.add(item);
    }
    digest.finish()
}

fn header(unsettled_fee_bits: i64) -> SyncItem {
    SyncItem::Header {
        active_epoch: EpochId(7),
        settled_epoch: EpochId(6),
        active_epoch_seed: Hash32::from_bytes([3; 32]),
        circulating_supply: Amount::from_bits(1_000),
        total_burned: Amount::from_bits(10),
        endurance_balance: Amount::from_bits(5),
        unsettled_fee_bits,
        seal_time_unix: 1_700_000_000,
    }
}

/// Everything a snapshot carries besides the ledger tree is part of the root a precommit
/// attests: a snapshot whose unsettled fees, finalized transactions or reward tallies differ
/// from what the committee held has another root, and is refused like a wrong ledger.
#[test]
fn the_attested_root_covers_every_value_a_snapshot_carries() {
    let ledger_root = Hash32::from_bytes([9; 32]);
    let honest = vec![
        header(1_234),
        SyncItem::FinalizedTx(Hash32::from_bytes([1; 32])),
        SyncItem::MinerBalance {
            address: Address::from_bytes([2; 32]),
            amount: Amount::from_bits(77),
        },
    ];
    let attested = attested_snapshot_root(&ledger_root, &digest_of(&honest));

    let mut more_fees = honest.clone();
    more_fees[0] = header(1_235);
    let mut extra_tx = honest.clone();
    extra_tx.push(SyncItem::FinalizedTx(Hash32::from_bytes([4; 32])));
    let mut bigger_tally = honest.clone();
    bigger_tally[2] = SyncItem::MinerBalance {
        address: Address::from_bytes([2; 32]),
        amount: Amount::from_bits(78),
    };
    let mut reordered = honest.clone();
    reordered.swap(1, 2);
    for forged in [more_fees, extra_tx, bigger_tally, reordered] {
        assert_ne!(
            attested_snapshot_root(&ledger_root, &digest_of(&forged)),
            attested
        );
    }
    assert_ne!(
        attested_snapshot_root(&Hash32::from_bytes([8; 32]), &digest_of(&honest)),
        attested,
        "the ledger root is part of it too"
    );
}

/// A joiner computes the same digest from the pages it receives as the server did from the
/// items it pinned, although the served pages also carry the chain of seals and key bundles.
#[test]
fn a_joiner_digests_the_served_pages_as_the_server_digested_its_items() {
    let state = {
        let mut state = vec![header(5)];
        state.extend(items(1, 3_000));
        state
    };
    let identity = PeerIdentity::from_seed([5; 32]);
    let mut served = vec![SyncItem::ValidatorKeyBundle(
        identity.validator_key_bundle().clone(),
    )];
    served.extend(state.iter().cloned());
    let pages = SyncPages::new(served);
    let mut joiner = InFlightWanSync::default();
    joiner.begin("127.0.0.1:9".parse().unwrap());
    let total = pages.page_count();
    let now = Instant::now();
    for page in 0..total {
        let progress = joiner.accept(7, page, total, pages.page(page).unwrap().to_vec(), now);
        assert_eq!(progress == SyncProgress::Complete, page + 1 == total);
    }
    assert_eq!(joiner.digest, digest_of(&state));
}
