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

fn tx_item(i: u32) -> SyncItem {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&i.to_le_bytes());
    SyncItem::FinalizedTx(Hash32::from_bytes(b))
}

fn requested_pages(msgs: &[P2pMessage]) -> Vec<u32> {
    msgs.iter()
        .map(|m| match m {
            P2pMessage::SyncChunkRequest { page, .. } => *page,
            _ => panic!("unexpected message"),
        })
        .collect()
}

fn joiner() -> InFlightWanSync {
    let mut s = InFlightWanSync::default();
    s.begin("127.0.0.1:9000".parse().unwrap());
    s
}

/// Pages arriving out of order are held back and applied in order; duplicates are ignored.
#[test]
fn pages_apply_in_order_whatever_order_they_arrive() {
    let mut s = joiner();
    let now = Instant::now();
    assert_eq!(
        s.accept(9, 0, 4, vec![tx_item(0)], now),
        SyncProgress::Progress
    );
    let first = s.requests_due(now);
    assert_eq!(requested_pages(&first), vec![1, 2, 3]);

    assert_eq!(
        s.accept(9, 3, 4, vec![tx_item(3)], now),
        SyncProgress::Progress
    );
    assert_eq!(
        s.accept(9, 2, 4, vec![tx_item(2)], now),
        SyncProgress::Progress
    );
    assert!(s.finalized_txs.len() == 1, "pages 2 and 3 wait for page 1");
    assert_eq!(
        s.accept(9, 3, 4, vec![tx_item(3)], now),
        SyncProgress::Ignored
    );
    assert_eq!(
        s.accept(9, 1, 4, vec![tx_item(1)], now),
        SyncProgress::Complete
    );
    assert_eq!(s.finalized_txs.len(), 4);
    // A page from an earlier, finished part of the sync changes nothing.
    assert_eq!(
        s.accept(9, 1, 4, vec![tx_item(99)], now),
        SyncProgress::Ignored
    );
}

/// No more than `SYNC_PAGE_WINDOW` pages are outstanding, and slow pages are asked again.
#[test]
fn the_window_is_bounded_and_slow_pages_are_retried() {
    let mut s = joiner();
    let now = Instant::now();
    assert!(
        requested_pages(&s.requests_due(now)).is_empty(),
        "page 0 is in flight"
    );
    assert_eq!(
        requested_pages(&s.requests_due(now + SYNC_PAGE_RETRY)),
        vec![0],
        "the first page is retried"
    );
    s.accept(5, 0, 100, vec![tx_item(0)], now);
    let asked = requested_pages(&s.requests_due(now));
    assert_eq!(asked, (1..=SYNC_PAGE_WINDOW as u32).collect::<Vec<_>>());
    assert!(requested_pages(&s.requests_due(now)).is_empty());
    // One page arrives: one new page may be asked for.
    s.accept(5, 2, 100, vec![tx_item(2)], now);
    assert!(
        requested_pages(&s.requests_due(now)).is_empty(),
        "page 2 is held, not applied"
    );
    s.accept(5, 1, 100, vec![tx_item(1)], now);
    assert_eq!(requested_pages(&s.requests_due(now)), vec![9, 10]);
    // Everything still outstanding is asked again once it is overdue.
    let retried = requested_pages(&s.requests_due(now + SYNC_PAGE_RETRY));
    assert_eq!(retried, (3..=10).collect::<Vec<_>>());
}

/// A page further ahead than the request window is not stored, and naming `u32::MAX`
/// pages is refused before any of them are kept. The certificate check runs only when
/// the last page is in, so neither may accumulate.
#[test]
fn a_peer_cannot_grow_the_sync_ahead_of_the_window_or_without_a_page_cap() {
    let mut s = joiner();
    let now = Instant::now();
    assert_eq!(
        s.accept(9, 0, 100, vec![tx_item(0)], now),
        SyncProgress::Progress
    );
    let far = 1 + SYNC_PAGE_WINDOW as u32;
    assert_eq!(
        s.accept(9, far, 100, vec![tx_item(far)], now),
        SyncProgress::Ignored
    );
    assert!(s.received.is_empty(), "a page past the window was stored");
    assert_eq!(s.finalized_txs.len(), 1);
    assert_eq!(s.held_bytes, tx_item(0).framed_len());

    let mut fresh = joiner();
    assert_eq!(
        fresh.accept(9, 0, u32::MAX, vec![tx_item(0)], now),
        SyncProgress::OverLimit
    );
    assert!(fresh.finalized_txs.is_empty());
    assert_eq!(fresh.snapshot_id, 0, "the oversized snapshot was started");
    assert_eq!(fresh.held_bytes, 0);
}

/// Items past the byte cap are refused and the page that crossed it is not applied.
#[test]
fn sync_items_stop_at_the_uncertified_byte_cap() {
    let mut s = joiner();
    let now = Instant::now();
    let one = tx_item(1).framed_len();
    assert_eq!(
        s.accept_bounded(4, 0, 3, vec![tx_item(1)], now, 10, one),
        SyncProgress::Progress
    );
    assert_eq!(
        s.accept_bounded(4, 1, 3, vec![tx_item(2)], now, 10, one),
        SyncProgress::OverLimit
    );
    assert_eq!(
        s.finalized_txs.len(),
        1,
        "the page over the cap was applied"
    );
    assert_eq!(s.held_bytes, one);
}

/// If the source peer's snapshot changes, everything gathered so far is dropped.
#[test]
fn a_new_snapshot_starts_the_sync_again() {
    let mut s = joiner();
    let now = Instant::now();
    s.accept(5, 0, 3, vec![tx_item(0)], now);
    s.accept(5, 1, 3, vec![tx_item(1)], now);
    assert_eq!(s.finalized_txs.len(), 2);
    // Only page 0 of a different snapshot may restart the sync.
    assert_eq!(
        s.accept(6, 1, 3, vec![tx_item(7)], now),
        SyncProgress::Ignored
    );
    assert_eq!(
        s.accept(6, 0, 2, vec![tx_item(50)], now),
        SyncProgress::Progress
    );
    assert_eq!(s.finalized_txs.len(), 1);
    assert_eq!(s.snapshot_id, 6);
    // A late page of the old snapshot doesn't mix in.
    assert_eq!(
        s.accept(5, 2, 3, vec![tx_item(2)], now),
        SyncProgress::Ignored
    );
    assert_eq!(
        s.accept(6, 1, 2, vec![tx_item(51)], now),
        SyncProgress::Complete
    );
    assert_eq!(s.finalized_txs.len(), 2);
}

/// Page 0 of a different snapshot drops what was gathered, and it must not reset the stall
/// timer. A peer that sends a new snapshot every couple of seconds would otherwise keep the
/// joiner catching up forever. An empty page does not restart anything.
#[test]
fn a_replacement_snapshot_does_not_reset_the_stall_timer() {
    let mut s = joiner();
    let t0 = Instant::now();
    assert_eq!(
        s.accept(5, 0, 4, vec![tx_item(0)], t0),
        SyncProgress::Progress
    );
    assert_eq!(s.last_progress_at, Some(t0));

    let t1 = t0 + Duration::from_secs(1);
    assert_eq!(
        s.accept(6, 0, 4, vec![], t1),
        SyncProgress::Ignored,
        "an empty page restarted the sync"
    );
    assert_eq!(s.snapshot_id, 5);
    assert_eq!(s.finalized_txs.len(), 1);

    assert_eq!(
        s.accept(6, 0, 4, vec![tx_item(1)], t1),
        SyncProgress::Progress
    );
    assert_eq!(s.snapshot_id, 6);
    assert_eq!(s.finalized_txs.len(), 1);
    assert_eq!(
        s.last_progress_at,
        Some(t0),
        "the new snapshot postponed the stall"
    );

    // The next page of that same snapshot is real progress.
    let t2 = t0 + Duration::from_secs(2);
    assert_eq!(
        s.accept(6, 1, 4, vec![tx_item(2)], t2),
        SyncProgress::Progress
    );
    assert_eq!(s.last_progress_at, Some(t2));
}

#[test]
fn served_pages_cover_the_snapshot_exactly() {
    let items: Vec<SyncItem> = (0..5_000).map(tx_item).collect();
    let pages = SyncPages::new(items.clone());
    assert!(pages.page_count() >= 3);
    let joined: Vec<SyncItem> = (0..pages.page_count())
        .flat_map(|p| pages.page(p).unwrap().to_vec())
        .collect();
    assert_eq!(joined, items);
    assert!(pages.page(pages.page_count()).is_none());
}
