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

//! Attacks on private payments (`docs/CONSENSUS_PONC.md` §4.3.1): a double spend raced across
//! two halves of a committee, a spend against a stale root, and a certificate replayed on
//! another network or genesis.

use super::pool_spend_tests::*;
use super::*;

use xcr_crypto::Keypair;
use xcr_net::SealPoolSpendList;

/// Proves CLAIM-PRIV-11.
#[test]
fn a_double_spend_raced_across_two_halves_of_a_committee_settles_at_most_once() {
    let mut w = world("race");
    let pos = shield(&mut w, 1_000, 0x50);
    let to_shop = pay_bob(&w, pos, 600, 0x51);
    let to_self = pay_bob(&w, pos, 900, 0x52);
    let (comm, mut kps) = committee(7);

    // Seven members, two of them faulty and signing both spends. The five honest members are
    // split every possible way between the two spends; each votes for whichever reached it
    // first and then refuses the other.
    for honest_for_shop in 0..=5usize {
        let mut shop_voters: Vec<usize> = (0..honest_for_shop).collect();
        let mut self_voters: Vec<usize> = (honest_for_shop..5).collect();
        shop_voters.extend([5, 6]);
        self_voters.extend([5, 6]);
        let mut books: Vec<PoolSpendBook> = (0..5).map(|i| book(&w, 100 + i)).collect();
        for (i, b) in books.iter_mut().enumerate() {
            let (mine, other) = if i < honest_for_shop {
                (&to_shop, &to_self)
            } else {
                (&to_self, &to_shop)
            };
            assert!(member_votes(&w, b, mine));
            assert!(!member_votes(&w, b, other), "an honest member votes once");
        }
        let mut certified = 0;
        for (spend, voters) in [(&to_shop, &shop_voters), (&to_self, &self_voters)] {
            let mut signers: Vec<&mut Keypair> = kps
                .iter_mut()
                .enumerate()
                .filter(|(i, _)| voters.contains(i))
                .map(|(_, kp)| kp)
                .collect();
            if certify(&comm, &mut signers, spend).is_some() {
                certified += 1;
            }
        }
        assert!(
            certified <= 1,
            "split {honest_for_shop}: both spends certified"
        );
        // The next split starts from members that have voted for nothing.
        for i in 0..books.len() {
            let _ = fs::remove_file(
                w.dir
                    .join(format!("member{}", 100 + i))
                    .join(POOL_SPEND_VOTES_FILE),
            );
        }
    }

    // The seal lists both (each was voted for by someone it needs): neither is applied, the
    // note is frozen, and nothing else may spend it.
    let pool = w.ledger.pq_pool_balance;
    let outcomes = apply(
        &mut w,
        &list_of(&[&to_shop, &to_self]),
        &[&to_shop, &to_self],
    );
    assert_eq!(
        state_of(&outcomes, &to_shop.id),
        Some(xcr_net::POOL_SPEND_FROZEN)
    );
    assert_eq!(
        state_of(&outcomes, &to_self.id),
        Some(xcr_net::POOL_SPEND_FROZEN)
    );
    assert_eq!(w.ledger.pq_pool_balance, pool);
    assert!(w.ledger.pq_pool_fast.is_frozen(&to_shop.nullifiers[0]));
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    assert!(check_spend(&chain(), &to_self, &w.ledger, FEE, &anchors, true).is_err());

    // The shop holds a certificate from the epoch the note was frozen in: a later seal releases
    // that spend and only that one. The other can never be certified or applied.
    let mut signers: Vec<&mut Keypair> = kps.iter_mut().take(5).collect();
    let cert = certify(&comm, &mut signers, &to_shop).expect("five of seven");
    let mut keeper = book(&w, 200);
    keeper.hold(to_shop.clone(), EPOCH);
    keeper.hold(to_self.clone(), EPOCH);
    keeper.certify(to_shop.id, cert);
    let release = keeper.build_list(&chain(), EpochId(EPOCH.0 + 1), &w.ledger, FEE);
    assert_eq!(release.releases, vec![to_shop.id]);
    assert!(release.spends.is_empty());
    let outcomes = apply(&mut w, &release, &[&to_shop, &to_self]);
    assert_eq!(
        state_of(&outcomes, &to_shop.id),
        Some(xcr_net::POOL_SPEND_SETTLED)
    );
    assert!(!w.ledger.pq_pool_fast.is_frozen(&to_shop.nullifiers[0]));
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    assert!(check_spend(&chain(), &to_self, &w.ledger, FEE, &anchors, true).is_err());
    let forced = SealPoolSpendList {
        spends: Vec::new(),
        releases: vec![to_self.id],
    };
    let outcomes = apply(&mut w, &forced, &[&to_self]);
    assert_eq!(
        state_of(&outcomes, &to_self.id),
        Some(xcr_net::POOL_SPEND_REFUSED)
    );
    assert_eq!(
        w.ledger.pq_pool_balance,
        Amount::from_bits(pool.bits() - FEE),
        "exactly one spend paid its fee out of the pool"
    );
}

/// Proves CLAIM-PRIV-11.
#[test]
fn a_spend_against_a_stale_root_is_refused_at_the_vote_and_at_the_seal() {
    let mut w = world("stale");
    let pos = shield(&mut w, 1_000, 0x60);
    let fresh = pay_bob(&w, pos, 600, 0x61);
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    assert_eq!(
        check_spend(&chain(), &fresh, &w.ledger, FEE, &anchors, true),
        Ok(())
    );
    // The window moves on by POOL_ANCHOR_WINDOW seals, each with a new root.
    for i in 0..POOL_ANCHOR_WINDOW as u8 {
        shield(&mut w, 100, 0x80 + i);
    }
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    assert_eq!(anchors.len(), POOL_ANCHOR_WINDOW);
    let stale = check_spend(&chain(), &fresh, &w.ledger, FEE, &anchors, true);
    assert!(stale.is_err_and(|why| why.contains("stale")), "{stale:?}");
    let mut member = book(&w, 0);
    assert!(!member_votes(&w, &mut member, &fresh));
    // A seal that lists it anyway changes nothing.
    let pool = w.ledger.pq_pool_balance;
    let outcomes = apply(&mut w, &list_of(&[&fresh]), &[&fresh]);
    assert_eq!(
        state_of(&outcomes, &fresh.id),
        Some(xcr_net::POOL_SPEND_REFUSED)
    );
    assert_eq!(w.ledger.pq_pool_balance, pool);
    assert!(!w.ledger.spent_nullifiers.contains(&fresh.nullifiers[0]));
    // The same payment proven against a recent anchor goes through.
    let renewed = pay_bob(&w, pos, 600, 0x62);
    let outcomes = apply(&mut w, &list_of(&[&renewed]), &[&renewed]);
    assert_eq!(
        state_of(&outcomes, &renewed.id),
        Some(xcr_net::POOL_SPEND_SETTLED)
    );
}

/// Proves CLAIM-PRIV-11.
#[test]
fn a_certificate_replayed_on_another_network_or_genesis_proves_nothing() {
    let mut w = world("replay");
    let pos = shield(&mut w, 1_000, 0x70);
    let spend = pay_bob(&w, pos, 600, 0x71);
    let (comm, mut kps) = committee(4);
    let mut signers: Vec<&mut Keypair> = kps.iter_mut().collect();
    let cert = certify(&comm, &mut signers, &spend).unwrap();
    let here = chain();
    assert!(cert.verify(
        &here,
        &comm,
        &pool_spend_vote_digest(&here, &spend.id),
        None
    ));
    let other_network = ChainDomain::new("xcr-other-network", here.genesis_hash);
    let other_run = ChainDomain::new(here.chain_id, Hash32([0xee; 32]));
    for there in [other_network, other_run] {
        // The votes were cast over this network's digest: there they certify nothing.
        let digest_there = pool_spend_vote_digest(&there, &spend.id);
        assert_ne!(digest_there, pool_spend_vote_digest(&here, &spend.id));
        assert!(!cert.verify(&there, &comm, &digest_there, None));
        // And the spend itself is not one there: another id, and its proof fails.
        let moved = PoolSpend::decode(&there, &spend.bytes).unwrap();
        assert_ne!(moved.id, spend.id);
        let anchors = w.ledger.pq_pool_fast.anchors.clone();
        assert_eq!(
            check_spend(&there, &moved, &w.ledger, FEE, &anchors, true),
            Err("invalid spend proof")
        );
    }
    // Here it settles.
    let outcomes = apply(&mut w, &list_of(&[&spend]), &[&spend]);
    assert_eq!(
        state_of(&outcomes, &spend.id),
        Some(xcr_net::POOL_SPEND_SETTLED)
    );
}

/// A deposit into the pool takes money from a Pocket and stays a contract operation, where the
/// deposit gate applies. Nothing on the fast path takes one: not the vote, not the node that
/// coordinates it, and not a seal's list, even one naming a forged entry.
/// Proves CLAIM-PRIV-11.
#[test]
fn a_deposit_cannot_enter_the_pool_through_the_fast_path() {
    use xcr_stark::pool::create_note;
    use xcr_stark::pool_tx::{Deposit, build_pool_tx};

    let mut w = world("deposit_bypass");
    let c = chain();
    // A pool that already holds a note, so the seal has an anchor and a balance.
    shield(&mut w, 1_000, 0x70);
    let out = create_note(&w.alice.address(), 4_000 - FEE, b"", &[0x71; 32]).unwrap();
    let mut tx = build_pool_tx(
        &c,
        w.tree.root(),
        &[],
        &[out],
        FEE,
        Some(Deposit {
            from: w.pocket.address(),
            amount: 4_000,
            public_key: w.pocket.public_key(),
            signature: Vec::new(),
        }),
        None,
        [0x71; 32],
    )
    .unwrap();
    let sig = w
        .pocket
        .sign_publishing_key_bundle(tx.tx_id(&c).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();

    // Refused: the fast path does not read it as a pool spend.
    assert!(!is_fast_spend(&tx));
    assert!(PoolSpend::decode(&c, &tx.to_bytes()).is_none());

    // Refused: a forged entry (built without `decode`) is refused at the vote and at the seal,
    // and the Pocket and the pool are untouched.
    let forged = PoolSpend {
        id: tx.tx_id(&c),
        bytes: tx.to_bytes(),
        nullifiers: Vec::new(),
        tx,
    };
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    assert!(check_spend(&c, &forged, &w.ledger, FEE, &anchors, true).is_err());
    let pocket = w.ledger.pockets[&w.pocket.address()].state.balance;
    let pool = w.ledger.pq_pool_balance;
    let outcomes = apply(&mut w, &list_of(&[&forged]), &[&forged]);
    assert_eq!(
        state_of(&outcomes, &forged.id),
        Some(xcr_net::POOL_SPEND_REFUSED)
    );
    assert_eq!(w.ledger.pockets[&w.pocket.address()].state.balance, pocket);
    assert_eq!(w.ledger.pq_pool_balance, pool);

    // Allowed: an ordinary spend from the same pool is still taken.
    let pos = shield(&mut w, 1_000, 0x72);
    let spend = pay_bob(&w, pos, 600, 0x73);
    let anchors = w.ledger.pq_pool_fast.anchors.clone();
    assert_eq!(
        check_spend(&c, &spend, &w.ledger, FEE, &anchors, true),
        Ok(())
    );
}
