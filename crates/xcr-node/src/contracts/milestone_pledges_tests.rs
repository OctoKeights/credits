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

//! Milestone pledges against a real ledger: funding, tranche releases at seal times, the
//! backer veto and its refund, Pockets that are missing when money is due, and the plain
//! pledge beside them.

use super::*;
use std::collections::BTreeSet;
use std::path::PathBuf;

use xcr_sdk::milestone_pledges::{
    MAX_PLEDGE_BACKERS, Tranche, pro_rata_refund, sign_group_pledge_veto,
    sign_milestone_pledge_create, tranche_amounts,
};
use xcr_sdk::{sign_group_pledge_create, sign_group_pledge_join};
use xcr_storage::{
    ArchivedBatch, MILESTONE_COMPLETED, MILESTONE_FUNDED, MILESTONE_OPEN, MILESTONE_REFUNDED,
    MILESTONE_VETOED, StoredMilestonePledge,
};
use xcr_types::{Address, EpochId};

const CREATOR: [u8; 32] = [0xC1; 32];
const BEN: [u8; 32] = [0xBE; 32];
const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB1; 32];
const CAROL: [u8; 32] = [0xCA; 32];
/// Someone with a Pocket who backs nothing.
const MALLORY: [u8; 32] = [0x3F; 32];
const T0: u64 = 1_900_000_000;
const DEADLINE: u64 = T0 + 1_000;
const SECOND: u64 = DEADLINE + 100;
const THIRD: u64 = DEADLINE + 200;
const FEE: u64 = MIN_BASE_FEE_BITS;

fn xcr(credits: u64) -> Amount {
    Amount::from_credits(credits).unwrap()
}

fn bits(n: u64) -> Amount {
    Amount::from_bits(n)
}

fn addr(seed: &[u8; 32]) -> Address {
    xcr_sdk::pocket_keypair(seed).address()
}

/// 25% at funding, 35% at [`SECOND`], 40% at [`THIRD`].
fn schedule() -> Vec<Tranche> {
    vec![
        Tranche {
            share_bps: 2_500,
            unlock_unix: 0,
        },
        Tranche {
            share_bps: 3_500,
            unlock_unix: SECOND,
        },
        Tranche {
            share_bps: 4_000,
            unlock_unix: THIRD,
        },
    ]
}

/// A ledger with its log's path, and what its users have paid in fees so far.
struct World {
    l: PersistentLedger,
    path: PathBuf,
    /// Everything the ledger accounted for at the start.
    start: u128,
    fees: u128,
}

impl World {
    /// Alice, Bob, Carol and Mallory hold 100 XCR each; the creator and the beneficiary hold
    /// a Pocket with nothing in it.
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr_milestone_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credit.wal");
        let mut l = PersistentLedger::open(&path).unwrap();
        l.append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(1),
            minted_emission: xcr(410),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
        for (seed, credits) in [
            (ALICE, 100),
            (BOB, 100),
            (CAROL, 100),
            (MALLORY, 100),
            (CREATOR, 10),
            (BEN, 0),
        ] {
            let kp = xcr_sdk::pocket_keypair(&seed);
            l.append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(xcr(credits), xcr(1_000)),
            })
            .unwrap();
        }
        let start = l.total_live_accounted_bits();
        Self {
            l,
            path,
            start,
            fees: 0,
        }
    }

    fn balance(&self, seed: &[u8; 32]) -> u64 {
        self.l.pockets[&addr(seed)].state.balance.bits()
    }

    fn pledge(&self, id: &Hash32) -> &StoredMilestonePledge {
        &self.l.milestone_pledges[id]
    }

    fn locked(&self) -> u64 {
        self.l.supply_check_report().locked_contracts_total.bits()
    }

    /// The supply check, exact: what the ledger accounts for (Pockets, archived Pockets and
    /// money held by contracts) plus the fees its users paid is what it started with.
    fn check(&self) {
        assert_eq!(
            self.l.total_live_accounted_bits() + self.fees,
            self.start,
            "the supply check moved"
        );
    }

    /// Runs `req` at seal time `now`: `(accepted, message, changed the ledger)`.
    fn run(&mut self, req: &NodeRpcRequest, now: u64) -> (bool, String, bool) {
        let (resp, mutated) = execute_contract_rpc_at(
            &crate::test_chain(),
            req,
            &mut self.l,
            &mut BTreeMap::new(),
            &mut 0i64,
            &crate::test_genesis_rules(),
            now,
        )
        .unwrap();
        let out = match resp {
            NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            } => (accepted, message, mutated),
            other => panic!("unexpected {other:?}"),
        };
        if out.2 {
            self.fees += match req {
                NodeRpcRequest::JoinGroupPledge { fee, .. }
                | NodeRpcRequest::VetoGroupPledge { fee, .. }
                | NodeRpcRequest::CreateGroupPledge { fee, .. }
                | NodeRpcRequest::CreateMilestonePledge { fee, .. } => u128::from(fee.bits()),
                _ => 0,
            };
        }
        self.check();
        out
    }

    /// Runs `req` and expects it to be accepted and to change the ledger.
    fn ok(&mut self, req: &NodeRpcRequest, now: u64) -> String {
        let (ok, msg, mutated) = self.run(req, now);
        assert!(ok && mutated, "{msg}");
        msg
    }

    /// Runs `req` and expects it refused with `reason`, and nothing changed.
    fn refused(&mut self, req: &NodeRpcRequest, now: u64, reason: &str) {
        let root = self.l.state_merkle_root();
        let records = self.l.record_count();
        let (ok, msg, mutated) = self.run(req, now);
        assert!(!ok && !mutated, "{msg}");
        assert!(msg.contains(reason), "expected {reason:?} in {msg:?}");
        assert_eq!(self.l.state_merkle_root(), root);
        assert_eq!(self.l.record_count(), records);
    }

    /// What every node does after a seal's operations: pays what has fallen due by `now`.
    /// Checks that it only ever credits. Returns how many pledges changed.
    fn settle(&mut self, now: u64) -> usize {
        self.l.watch_spenders();
        let changed = settle_milestone_pledges(&mut self.l, now).unwrap();
        assert!(
            self.l.end_spend_guard().is_empty(),
            "seal-time settlement debited a Pocket"
        );
        self.check();
        changed
    }

    /// Closes the ledger and replays its log; then compacts it and replays that. The state
    /// root, the supply check and the live pledges must come back the same each time.
    fn reopen_and_compact(&mut self) {
        let root = self.l.state_merkle_root();
        let live: Vec<StoredMilestonePledge> = self
            .l
            .milestone_pledges
            .values()
            .filter(|p| p.is_live())
            .cloned()
            .collect();
        let same = |l: &PersistentLedger, what: &str| {
            assert_eq!(l.state_merkle_root(), root, "{what}");
            let now: Vec<_> = l
                .milestone_pledges
                .values()
                .filter(|p| p.is_live())
                .cloned()
                .collect();
            assert_eq!(now, live, "{what}");
        };
        self.l = PersistentLedger::open(&self.path).unwrap();
        same(&self.l, "after replaying the log");
        self.check();
        self.l.compact_checkpoint().unwrap();
        same(&self.l, "after compaction");
        self.l = PersistentLedger::open(&self.path).unwrap();
        same(&self.l, "after replaying the compacted log");
        self.check();
    }

    /// Archives the Pocket of `seed`: the address has no Pocket until it is revived.
    fn archive(&mut self, seed: &[u8; 32]) -> ArchivedBatch {
        let batch = self
            .l
            .archive_pockets(&[addr(seed)], EpochId(2), false)
            .unwrap()
            .unwrap();
        assert!(!self.l.pockets.contains_key(&addr(seed)));
        self.check();
        batch
    }

    fn revive(&mut self, seed: &[u8; 32], batch: &ArchivedBatch) {
        let (leaf, proof) = batch.tree.prove(&addr(seed)).unwrap();
        self.l
            .revive_archived_pocket(batch.tree.root(), &leaf, &proof, None)
            .unwrap();
        self.check();
    }

    /// Creates the creator's pledge for the beneficiary with `goal` and [`schedule`].
    fn create(&mut self, goal: Amount, salt: u8) -> Hash32 {
        let (req, id) = create_req(goal, &schedule(), DEADLINE, salt);
        self.ok(&req, T0);
        id
    }

    fn done(self) {
        let _ = std::fs::remove_dir_all(self.path.parent().unwrap());
    }
}

fn create_req(
    goal: Amount,
    tranches: &[Tranche],
    deadline: u64,
    salt: u8,
) -> (NodeRpcRequest, Hash32) {
    let (creator, creator_pubkey, id, sig65) = sign_milestone_pledge_create(
        &crate::test_chain(),
        &CREATOR,
        &addr(&BEN),
        "Bridge repair",
        goal,
        deadline,
        tranches,
        bits(FEE),
        [salt; 16],
    )
    .unwrap();
    (
        NodeRpcRequest::CreateMilestonePledge {
            group_pledge_id: id,
            creator,
            creator_pubkey,
            beneficiary: addr(&BEN),
            title: "Bridge repair".to_owned(),
            goal_amount: goal,
            deadline_unix: deadline,
            tranches: tranches
                .iter()
                .map(|t| (t.share_bps, t.unlock_unix))
                .collect(),
            fee: bits(FEE),
            salt: [salt; 16],
            sig65,
        },
        id,
    )
}

fn join_req(seed: &[u8; 32], id: &Hash32, amount: Amount, salt: u8) -> NodeRpcRequest {
    let (backer, backer_pubkey, pledge_id, sig65) = sign_group_pledge_join(
        &crate::test_chain(),
        seed,
        id,
        amount,
        bits(FEE),
        [salt; 16],
    );
    NodeRpcRequest::JoinGroupPledge {
        pledge_id,
        group_pledge_id: *id,
        backer,
        backer_pubkey,
        amount,
        fee: bits(FEE),
        salt: [salt; 16],
        sig65,
    }
}

fn veto_req(seed: &[u8; 32], id: &Hash32, withdraw: bool, salt: u8) -> NodeRpcRequest {
    let (backer, backer_pubkey, veto_id, sig65) = sign_group_pledge_veto(
        &crate::test_chain(),
        seed,
        id,
        withdraw,
        bits(FEE),
        [salt; 16],
    );
    NodeRpcRequest::VetoGroupPledge {
        veto_id,
        group_pledge_id: *id,
        backer,
        backer_pubkey,
        withdraw,
        fee: bits(FEE),
        salt: [salt; 16],
        sig65,
    }
}

/// A pledge with goal 40 XCR that Alice (10 XCR and 3 bits) and Bob (30 XCR and 4 bits) fund.
/// The pot is deliberately not a round number. Returns the pledge's id and the pot.
fn funded(w: &mut World) -> (Hash32, Amount) {
    let id = w.create(xcr(40), 1);
    let a = xcr(10).checked_add(bits(3)).unwrap();
    let b = xcr(30).checked_add(bits(4)).unwrap();
    w.ok(&join_req(&ALICE, &id, a, 1), T0 + 10);
    assert_eq!(w.pledge(&id).status, MILESTONE_OPEN);
    let msg = w.ok(&join_req(&BOB, &id, b, 1), T0 + 10);
    assert!(msg.contains("funded"), "{msg}");
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    let pot = a.checked_add(b).unwrap();
    // Funding pays nobody by itself: the whole pot is held.
    assert_eq!(w.balance(&BEN), 0);
    assert_eq!(w.locked(), pot.bits());
    (id, pot)
}

#[test]
fn a_funded_pledge_releases_the_first_tranche_only() {
    let mut w = World::new("first");
    let (id, pot) = funded(&mut w);
    let amounts = tranche_amounts(pot, &schedule());
    assert_eq!(
        amounts.iter().map(|a| a.bits()).sum::<u64>(),
        pot.bits(),
        "the tranches sum to the pot"
    );

    assert_eq!(w.settle(T0 + 10), 1);
    assert_eq!(w.balance(&BEN), amounts[0].bits());
    assert_eq!(w.pledge(&id).released_tranches, 1);
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    // The rest stays held by the protocol, exactly.
    assert_eq!(w.locked(), pot.bits() - amounts[0].bits());
    assert_eq!(w.balance(&ALICE), xcr(90).bits() - 3 - FEE);
    assert_eq!(w.balance(&BOB), xcr(70).bits() - 4 - FEE);

    // Settling again at the same time, or any time before the next unlock, pays nothing.
    let root = w.l.state_merkle_root();
    assert_eq!(w.settle(T0 + 10), 0);
    assert_eq!(w.settle(DEADLINE), 0);
    assert_eq!(w.l.state_merkle_root(), root);
    assert_eq!(w.balance(&BEN), amounts[0].bits());

    // A funded pledge takes no more money.
    w.refused(
        &join_req(&CAROL, &id, xcr(1), 1),
        T0 + 20,
        "no longer taking contributions",
    );
    w.reopen_and_compact();
    w.done();
}

#[test]
fn later_tranches_release_at_their_seal_times_and_not_before() {
    let mut w = World::new("later");
    let (id, pot) = funded(&mut w);
    let amounts = tranche_amounts(pot, &schedule());
    assert_eq!(w.settle(T0 + 10), 1);

    assert_eq!(w.settle(SECOND - 1), 0);
    assert_eq!(w.pledge(&id).released_tranches, 1);
    assert_eq!(w.settle(SECOND), 1);
    assert_eq!(w.pledge(&id).released_tranches, 2);
    assert_eq!(w.balance(&BEN), amounts[0].bits() + amounts[1].bits());
    assert_eq!(w.locked(), amounts[2].bits());
    w.reopen_and_compact();

    assert_eq!(w.settle(THIRD - 1), 0);
    assert_eq!(w.settle(THIRD), 1);
    let p = w.pledge(&id).clone();
    assert_eq!(p.status, MILESTONE_COMPLETED);
    assert_eq!(p.released_tranches, 3);
    assert_eq!(p.closed_unix, THIRD);
    assert!(!p.is_live());
    // The beneficiary has the whole pot, to the bit, and nothing is held.
    assert_eq!(w.balance(&BEN), pot.bits());
    assert_eq!(w.locked(), 0);
    assert_eq!(w.settle(THIRD + 1_000_000), 0);

    // After everything was released there is nothing left to veto.
    w.refused(&veto_req(&BOB, &id, false, 1), THIRD + 1, "has ended");
    w.reopen_and_compact();
    w.done();
}

#[test]
fn a_seal_long_after_several_unlocks_pays_them_together() {
    let mut w = World::new("together");
    let (id, pot) = funded(&mut w);
    // No seal ran between funding and the last unlock: one settlement pays all three.
    assert_eq!(w.settle(THIRD + 5), 1);
    assert_eq!(w.balance(&BEN), pot.bits());
    assert_eq!(w.pledge(&id).status, MILESTONE_COMPLETED);
    assert_eq!(w.locked(), 0);
    w.done();
}

#[test]
fn a_beneficiary_without_a_pocket_is_paid_once_it_has_one() {
    let mut w = World::new("nopocket");
    let id = w.create(xcr(40), 1);
    // The beneficiary's Pocket is archived after the pledge was created.
    let batch = w.archive(&BEN);
    w.ok(&join_req(&ALICE, &id, xcr(10), 1), T0 + 10);
    w.ok(&join_req(&BOB, &id, xcr(30), 1), T0 + 10);
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);

    // Nothing is released, nothing is lost, and no Pocket appears for the address.
    for now in [T0 + 10, SECOND, SECOND + 1] {
        assert_eq!(w.settle(now), 0);
        assert_eq!(w.pledge(&id).released_tranches, 0);
        assert_eq!(w.locked(), xcr(40).bits());
        assert!(!w.l.pockets.contains_key(&addr(&BEN)));
    }
    w.reopen_and_compact();

    // The Pocket comes back: the next seal pays both tranches that are due by then.
    w.revive(&BEN, &batch);
    assert_eq!(w.settle(SECOND + 2), 1);
    assert_eq!(w.pledge(&id).released_tranches, 2);
    assert_eq!(w.balance(&BEN), xcr(24).bits());
    assert_eq!(w.locked(), xcr(16).bits());
    assert_eq!(w.settle(THIRD), 1);
    assert_eq!(w.balance(&BEN), xcr(40).bits());
    w.done();
}

#[test]
fn a_veto_at_exactly_half_does_nothing_and_one_bit_more_passes() {
    let mut w = World::new("half");
    let id = w.create(xcr(40), 1);
    // Alice pledges exactly half of the pot, Bob one bit less than half, Carol one bit.
    w.ok(&join_req(&ALICE, &id, xcr(20), 1), T0 + 10);
    w.ok(&join_req(&BOB, &id, bits(xcr(20).bits() - 1), 1), T0 + 10);
    w.ok(&join_req(&CAROL, &id, bits(1), 1), T0 + 10);
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    assert_eq!(w.settle(T0 + 10), 1);
    let first = xcr(10).bits();
    assert_eq!(w.balance(&BEN), first);

    // Exactly half of the pledged weight: recorded, and nothing else happens.
    let alice_before = w.balance(&ALICE);
    let msg = w.ok(&veto_req(&ALICE, &id, false, 1), T0 + 20);
    assert!(msg.contains("veto recorded"), "{msg}");
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    assert_eq!(w.pledge(&id).vetoes, vec![addr(&ALICE)]);
    assert!(w.pledge(&id).owed.is_empty());
    // The veto cost its signer the minimum fee and moved nothing else.
    assert_eq!(w.balance(&ALICE), alice_before - FEE);
    assert_eq!(w.settle(T0 + 20), 0);
    assert_eq!(w.locked(), xcr(30).bits());
    // Releases go on while the veto is below the threshold.
    assert_eq!(w.settle(SECOND), 1);
    assert_eq!(w.balance(&BEN), xcr(24).bits());
    w.reopen_and_compact();

    // Carol's single bit takes the vetoed weight to one bit more than half: it passes.
    let msg = w.ok(&veto_req(&CAROL, &id, false, 1), SECOND + 1);
    assert!(msg.contains("veto passed"), "{msg}");
    let p = w.pledge(&id).clone();
    assert_eq!(p.status, MILESTONE_VETOED);
    let unreleased = xcr(16);
    assert_eq!(
        p.owed.iter().map(|(_, a)| a.bits()).sum::<u64>(),
        unreleased.bits()
    );
    // The veto itself credits nobody; the money is still held.
    assert_eq!(w.locked(), unreleased.bits());
    w.done();
}

#[test]
fn crossing_the_threshold_refunds_the_unreleased_part_pro_rata_and_stops_releases() {
    let mut w = World::new("refund");
    // Pledges of 7, 5 and 3 bits towards a goal of 15 bits: small enough to work out by hand.
    let id = w.create(bits(15), 1);
    w.ok(&join_req(&ALICE, &id, bits(7), 1), T0 + 10);
    w.ok(&join_req(&BOB, &id, bits(5), 1), T0 + 10);
    w.ok(&join_req(&CAROL, &id, bits(3), 1), T0 + 10);
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    // Tranches of 15 bits at 25% / 35% / 40%: 3, 5 and the remaining 7.
    assert_eq!(w.settle(T0 + 10), 1);
    assert_eq!(w.balance(&BEN), 3);
    let before = [w.balance(&ALICE), w.balance(&BOB), w.balance(&CAROL)];

    // Alice alone holds 7 of 15: twice 7 is not more than 15.
    w.ok(&veto_req(&ALICE, &id, false, 1), T0 + 20);
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    // With Bob it is 12 of 15: the veto passes.
    w.ok(&veto_req(&BOB, &id, false, 1), T0 + 30);
    assert_eq!(w.pledge(&id).status, MILESTONE_VETOED);
    assert_eq!(w.pledge(&id).closed_unix, T0 + 30);
    assert_eq!(w.settle(T0 + 30), 1);

    // 12 bits are unreleased. Rounded down: 12*7/15 = 5, 12*5/15 = 4, 12*3/15 = 2. That is
    // 11; the one bit left over goes to the backer with the lowest address.
    let mut shares = [(addr(&ALICE), 5u64), (addr(&BOB), 4), (addr(&CAROL), 2)];
    let lowest = *shares.iter().map(|(a, _)| a).min().unwrap();
    for (a, share) in &mut shares {
        if *a == lowest {
            *share += 1;
        }
    }
    assert_eq!(shares.iter().map(|(_, s)| s).sum::<u64>(), 12);
    assert_eq!(w.balance(&ALICE), before[0] - FEE + shares[0].1);
    assert_eq!(w.balance(&BOB), before[1] - FEE + shares[1].1);
    assert_eq!(w.balance(&CAROL), before[2] + shares[2].1);
    // The pure rule gives the same split.
    let by_rule = pro_rata_refund(bits(12), &w.pledge(&id).pledges).unwrap();
    for (a, share) in shares {
        assert!(by_rule.contains(&(a, bits(share))));
    }

    // The pledge is over: nothing is held, the beneficiary keeps the first tranche only, and
    // no later seal releases anything.
    let p = w.pledge(&id).clone();
    assert!(!p.is_live() && p.owed.is_empty());
    assert_eq!(p.released_tranches, 1);
    assert_eq!(w.locked(), 0);
    for now in [SECOND, THIRD, THIRD + 1_000_000] {
        assert_eq!(w.settle(now), 0);
    }
    assert_eq!(w.balance(&BEN), 3);
    w.reopen_and_compact();
    w.done();
}

#[test]
fn a_veto_cancels_a_tranche_that_was_due_but_not_yet_released() {
    let mut w = World::new("due");
    let id = w.create(xcr(40), 1);
    let batch = w.archive(&BEN);
    w.ok(&join_req(&ALICE, &id, xcr(10), 1), T0 + 10);
    w.ok(&join_req(&BOB, &id, xcr(30), 1), T0 + 10);
    assert_eq!(w.settle(SECOND), 0);
    // Two tranches are due and unreleased. The veto cancels them with the third: what counts
    // is what was released, and that is nothing.
    w.ok(&veto_req(&BOB, &id, false, 1), SECOND + 1);
    w.revive(&BEN, &batch);
    assert_eq!(w.settle(SECOND + 1), 1);
    assert_eq!(w.balance(&BEN), 0);
    assert_eq!(w.balance(&ALICE), xcr(100).bits() - FEE);
    assert_eq!(w.balance(&BOB), xcr(100).bits() - 2 * FEE);
    assert_eq!(w.locked(), 0);
    w.done();
}

#[test]
fn vetoes_that_must_be_refused() {
    let mut w = World::new("refused");
    let id = w.create(xcr(40), 1);
    w.ok(&join_req(&ALICE, &id, xcr(10), 1), T0 + 10);

    // Before the pledge is funded there is nothing to veto.
    w.refused(&veto_req(&ALICE, &id, false, 1), T0 + 11, "not funded yet");
    w.ok(&join_req(&BOB, &id, xcr(15), 1), T0 + 12);
    w.ok(&join_req(&CAROL, &id, xcr(15), 1), T0 + 12);
    assert_eq!(w.settle(T0 + 12), 1);

    // Someone who backed nothing.
    w.refused(&veto_req(&MALLORY, &id, false, 1), T0 + 20, "only a backer");
    // A pledge that does not exist.
    let nowhere = Hash32::from_bytes([9; 32]);
    w.refused(&veto_req(&ALICE, &nowhere, false, 1), T0 + 20, "not found");
    // A fee below the minimum.
    let (backer, backer_pubkey, veto_id, sig65) = sign_group_pledge_veto(
        &crate::test_chain(),
        &ALICE,
        &id,
        false,
        bits(FEE - 1),
        [1; 16],
    );
    let cheap = NodeRpcRequest::VetoGroupPledge {
        veto_id,
        group_pledge_id: id,
        backer,
        backer_pubkey,
        withdraw: false,
        fee: bits(FEE - 1),
        salt: [1; 16],
        sig65,
    };
    w.refused(&cheap, T0 + 20, "fee below");
    // Mallory's signature under Alice's name.
    let NodeRpcRequest::VetoGroupPledge { sig65: forged, .. } = veto_req(&MALLORY, &id, false, 1)
    else {
        unreachable!()
    };
    let mut forgery = veto_req(&ALICE, &id, false, 1);
    if let NodeRpcRequest::VetoGroupPledge { sig65, .. } = &mut forgery {
        *sig65 = forged;
    }
    w.refused(&forgery, T0 + 20, "invalid veto signature");
    // A veto sent as a withdrawal: the signature is over the other digest.
    let mut flipped = veto_req(&ALICE, &id, false, 1);
    if let NodeRpcRequest::VetoGroupPledge { withdraw, .. } = &mut flipped {
        *withdraw = true;
    }
    w.refused(&flipped, T0 + 20, "invalid veto signature");
    // A withdrawal with no veto standing.
    w.refused(
        &veto_req(&ALICE, &id, true, 1),
        T0 + 20,
        "no veto to withdraw",
    );

    // A real veto, then the very same request again (a replay), then a second veto by the
    // same backer under a new salt (a duplicate).
    let veto = veto_req(&ALICE, &id, false, 1);
    w.ok(&veto, T0 + 21);
    w.refused(&veto, T0 + 22, "already recorded");
    w.refused(&veto_req(&ALICE, &id, false, 2), T0 + 22, "already vetoed");
    assert_eq!(w.pledge(&id).vetoes, vec![addr(&ALICE)]);

    // A plain pledge has no veto, and a milestone pledge has no manual finalize.
    let (creator, creator_pubkey, plain_id, sig65) = sign_group_pledge_create(
        &crate::test_chain(),
        &CREATOR,
        &addr(&BEN),
        "Plain",
        xcr(5),
        DEADLINE,
        bits(FEE),
        [3; 16],
    )
    .unwrap();
    w.ok(
        &NodeRpcRequest::CreateGroupPledge {
            group_pledge_id: plain_id,
            creator,
            creator_pubkey,
            beneficiary: addr(&BEN),
            title: "Plain".to_owned(),
            goal_amount: xcr(5),
            deadline_unix: DEADLINE,
            fee: bits(FEE),
            salt: [3; 16],
            sig65,
        },
        T0 + 24,
    );
    w.ok(&join_req(&ALICE, &plain_id, xcr(1), 9), T0 + 24);
    w.refused(
        &veto_req(&ALICE, &plain_id, false, 1),
        T0 + 25,
        "plain group pledge has no veto",
    );
    w.refused(
        &NodeRpcRequest::FinalizeGroupPledge {
            group_pledge_id: id,
        },
        T0 + 25,
        "settles by itself",
    );
    w.done();
}

#[test]
fn a_veto_can_be_withdrawn_until_the_threshold_is_crossed() {
    let mut w = World::new("withdraw");
    let id = w.create(xcr(40), 1);
    w.ok(&join_req(&ALICE, &id, xcr(15), 1), T0 + 10);
    w.ok(&join_req(&BOB, &id, xcr(15), 1), T0 + 10);
    w.ok(&join_req(&CAROL, &id, xcr(10), 1), T0 + 10);
    assert_eq!(w.settle(T0 + 10), 1);

    // Alice vetoes and thinks again.
    let veto = veto_req(&ALICE, &id, false, 1);
    w.ok(&veto, T0 + 20);
    let alice = w.balance(&ALICE);
    let msg = w.ok(&veto_req(&ALICE, &id, true, 1), T0 + 21);
    assert!(msg.contains("withdrawn"), "{msg}");
    assert!(w.pledge(&id).vetoes.is_empty());
    assert_eq!(w.balance(&ALICE), alice - FEE);
    // The withdrawal cannot be replayed, and neither can the veto it undid.
    w.refused(&veto_req(&ALICE, &id, true, 1), T0 + 22, "already recorded");
    w.refused(&veto, T0 + 22, "already recorded");

    // Bob's veto alone (15 of 40) does not pass: Alice's no longer counts.
    w.ok(&veto_req(&BOB, &id, false, 1), T0 + 23);
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    assert_eq!(w.settle(SECOND), 1);
    w.reopen_and_compact();

    // Alice vetoes again with a new salt: 30 of 40 passes.
    w.ok(&veto_req(&ALICE, &id, false, 2), SECOND + 1);
    assert_eq!(w.pledge(&id).status, MILESTONE_VETOED);
    // Once the threshold is crossed the veto stands: nobody can withdraw.
    w.refused(&veto_req(&ALICE, &id, true, 2), SECOND + 2, "has ended");
    w.refused(&veto_req(&BOB, &id, true, 2), SECOND + 2, "has ended");
    assert_eq!(w.settle(SECOND + 2), 1);
    // The third tranche (40% of 40) went back pro rata: 6, 6 and 4.
    assert_eq!(w.balance(&BEN), xcr(24).bits());
    assert_eq!(w.balance(&ALICE), xcr(85 + 6).bits() - 4 * FEE);
    assert_eq!(w.balance(&BOB), xcr(85 + 6).bits() - 2 * FEE);
    assert_eq!(w.balance(&CAROL), xcr(90 + 4).bits() - FEE);
    w.done();
}

#[test]
fn a_backer_without_a_pocket_does_not_block_a_veto_refund_and_is_paid_later() {
    let mut w = World::new("owed");
    let id = w.create(xcr(40), 1);
    w.ok(&join_req(&ALICE, &id, xcr(10), 1), T0 + 10);
    w.ok(&join_req(&BOB, &id, xcr(10), 1), T0 + 10);
    w.ok(&join_req(&CAROL, &id, xcr(20), 1), T0 + 10);
    assert_eq!(w.settle(T0 + 10), 1);
    // Carol's Pocket is archived while her money is in the pledge.
    let batch = w.archive(&CAROL);

    w.ok(&veto_req(&ALICE, &id, false, 1), T0 + 20);
    w.ok(&veto_req(&BOB, &id, false, 1), T0 + 20);
    // Exactly half: Carol would have to veto too, and without a Pocket she cannot pay to.
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    w.refused(
        &veto_req(&CAROL, &id, false, 1),
        T0 + 21,
        "Pocket not found",
    );
    w.revive(&CAROL, &batch);
    w.ok(&veto_req(&CAROL, &id, false, 1), T0 + 22);
    assert_eq!(w.pledge(&id).status, MILESTONE_VETOED);
    let batch = w.archive(&CAROL);

    // Alice and Bob get their 7.5 XCR each at once. Carol's 15 stays held, and owed to her.
    assert_eq!(w.settle(T0 + 22), 1);
    let half = xcr(15).bits() / 2;
    assert_eq!(w.balance(&ALICE), xcr(90).bits() - 2 * FEE + half);
    assert_eq!(w.balance(&BOB), xcr(90).bits() - 2 * FEE + half);
    assert_eq!(w.pledge(&id).owed, vec![(addr(&CAROL), xcr(15))]);
    assert!(w.pledge(&id).is_live());
    assert_eq!(w.locked(), xcr(15).bits());
    assert!(!w.l.pockets.contains_key(&addr(&CAROL)));
    // Later seals change nothing while she has no Pocket, and the pledge is never cleared
    // away while it owes her.
    assert_eq!(w.settle(THIRD + 1_000_000), 0);
    assert_eq!(w.l.prune_closed_contracts(u64::MAX, 3_600), 0);
    w.reopen_and_compact();
    assert_eq!(w.pledge(&id).owed, vec![(addr(&CAROL), xcr(15))]);

    // She comes back: the next seal pays her, and the pledge is finished.
    w.revive(&CAROL, &batch);
    let carol = w.balance(&CAROL);
    assert_eq!(w.settle(THIRD + 1_000_001), 1);
    assert_eq!(w.balance(&CAROL), carol + xcr(15).bits());
    assert_eq!(w.locked(), 0);
    let p = w.pledge(&id).clone();
    assert!(!p.is_live());
    assert_eq!(p.closed_unix, THIRD + 1_000_001);
    w.reopen_and_compact();
    w.done();
}

#[test]
fn a_pledge_below_its_goal_is_refunded_at_the_deadline_by_the_seal() {
    let mut w = World::new("missed");
    let id = w.create(xcr(40), 1);
    w.ok(&join_req(&ALICE, &id, xcr(10), 1), T0 + 10);
    w.ok(&join_req(&BOB, &id, xcr(5), 1), T0 + 10);
    // Alice pledges twice: one entry, both amounts.
    w.ok(&join_req(&ALICE, &id, xcr(2), 2), T0 + 11);
    assert_eq!(w.pledge(&id).pledges.len(), 2);
    assert_eq!(w.locked(), xcr(17).bits());
    // The same join again is a replay.
    w.refused(
        &join_req(&ALICE, &id, xcr(2), 2),
        T0 + 12,
        "already recorded",
    );
    let batch = w.archive(&BOB);

    assert_eq!(w.settle(DEADLINE - 1), 0);
    assert_eq!(w.pledge(&id).status, MILESTONE_OPEN);
    // At the deadline it takes no more money, whether or not a seal has refunded it yet.
    w.refused(
        &join_req(&CAROL, &id, xcr(30), 1),
        DEADLINE,
        "deadline has passed",
    );

    // Alice has her 12 XCR back; Bob, who has no Pocket, is owed his 5 and blocks nobody.
    assert_eq!(w.settle(DEADLINE), 1);
    let p = w.pledge(&id).clone();
    assert_eq!(p.status, MILESTONE_REFUNDED);
    assert_eq!(p.owed, vec![(addr(&BOB), xcr(5))]);
    assert_eq!(w.balance(&ALICE), xcr(100).bits() - 2 * FEE);
    assert_eq!(w.locked(), xcr(5).bits());
    assert_eq!(w.balance(&BEN), 0);
    w.refused(
        &join_req(&CAROL, &id, xcr(30), 2),
        DEADLINE + 1,
        "no longer taking contributions",
    );
    w.refused(&veto_req(&ALICE, &id, false, 1), DEADLINE + 1, "has ended");
    w.reopen_and_compact();

    w.revive(&BOB, &batch);
    assert_eq!(w.settle(DEADLINE + 50), 1);
    assert_eq!(w.balance(&BOB), xcr(100).bits() - FEE);
    assert_eq!(w.locked(), 0);
    assert!(!w.pledge(&id).is_live());
    w.done();
}

#[test]
fn creation_is_checked_and_cannot_be_replayed_after_the_pledge_is_cleared_away() {
    let mut w = World::new("create");
    let bad = |edit: &dyn Fn(&mut Vec<Tranche>)| {
        let mut t = schedule();
        edit(&mut t);
        create_req(xcr(40), &t, DEADLINE, 5).0
    };
    w.refused(&bad(&|t| t.truncate(1)), T0, "2 to 4 tranches");
    w.refused(&bad(&|t| t[2].share_bps = 3_999), T0, "exactly 10000");
    w.refused(
        &bad(&|t| t[0].unlock_unix = T0 + 5),
        T0,
        "when the pledge is funded",
    );
    w.refused(
        &bad(&|t| t[1].unlock_unix = DEADLINE),
        T0,
        "after the deadline",
    );
    w.refused(
        &bad(&|t| t[2].unlock_unix = SECOND),
        T0,
        "after the one before it",
    );
    w.refused(
        &bad(&|t| t[2].unlock_unix = DEADLINE + 2 * 365 * 86_400 + 1),
        T0,
        "two years",
    );
    // A deadline that has already passed at the seal's time.
    w.refused(
        &create_req(xcr(40), &schedule(), DEADLINE, 5).0,
        DEADLINE,
        "deadline has already passed",
    );
    // A deadline more than a year after the seal's time.
    let far = T0 + 366 * 86_400;
    let far_schedule = [
        Tranche {
            share_bps: 5_000,
            unlock_unix: 0,
        },
        Tranche {
            share_bps: 5_000,
            unlock_unix: far + 1,
        },
    ];
    w.refused(
        &create_req(xcr(40), &far_schedule, far, 5).0,
        T0,
        "at most one year away",
    );
    // A schedule other than the one the creator signed.
    let (mut tampered, _) = create_req(xcr(40), &schedule(), DEADLINE, 5);
    if let NodeRpcRequest::CreateMilestonePledge { tranches, .. } = &mut tampered {
        tranches[0].0 = 9_000;
        tranches[1].0 = 500;
        tranches[2].0 = 500;
    }
    w.refused(&tampered, T0, "invalid milestone pledge signature");
    assert!(w.l.milestone_pledges.is_empty());

    // Creating is free and holds no money. Sending it again changes nothing.
    let (create, id) = create_req(xcr(40), &schedule(), DEADLINE, 5);
    let root = w.l.state_merkle_root();
    w.ok(&create, T0);
    assert_ne!(w.l.state_merkle_root(), root);
    assert_eq!(w.locked(), 0);
    let (ok, msg, mutated) = w.run(&create, T0 + 1);
    assert!(ok && !mutated, "{msg}");

    // Nobody joins. At the deadline it ends; a month later it is cleared away, and the state
    // root does not move when it goes.
    assert_eq!(w.settle(DEADLINE), 1);
    assert!(!w.pledge(&id).is_live());
    let ended = w.l.state_merkle_root();
    assert_eq!(w.l.prune_closed_contracts(DEADLINE + 30 * 86_400, 3_600), 1);
    assert!(w.l.milestone_pledges.is_empty());
    assert_eq!(w.l.state_merkle_root(), ended);
    // The signed creation cannot bring it back, and neither a join nor a veto finds it.
    w.refused(&create, DEADLINE + 31 * 86_400, "has since finished");
    w.refused(
        &join_req(&ALICE, &id, xcr(1), 1),
        DEADLINE + 31 * 86_400,
        "not found",
    );
    w.refused(
        &veto_req(&ALICE, &id, false, 1),
        DEADLINE + 31 * 86_400,
        "not found",
    );
    w.reopen_and_compact();
    w.done();
}

#[test]
fn each_operation_lowers_only_the_pocket_that_pays_for_it() {
    let mut w = World::new("spenders");
    let id = w.create(xcr(40), 1);
    let spenders_of = |w: &mut World, req: &NodeRpcRequest, now: u64| {
        w.l.watch_spenders();
        w.ok(req, now);
        w.l.end_spend_guard()
    };
    let only = |seed: &[u8; 32]| BTreeSet::from([addr(seed)]);
    assert_eq!(
        spenders_of(&mut w, &join_req(&ALICE, &id, xcr(10), 1), T0 + 10),
        only(&ALICE)
    );
    assert_eq!(
        spenders_of(&mut w, &join_req(&BOB, &id, xcr(30), 1), T0 + 10),
        only(&BOB)
    );
    w.settle(T0 + 10);
    // Bob's veto passes and decides a refund of 22.5 XCR to Bob himself. The record still
    // lowers his Pocket by the fee, so the seal reserves it; the refund is a later credit.
    let before = w.balance(&BOB);
    let records = w.l.record_count();
    assert_eq!(
        spenders_of(&mut w, &veto_req(&BOB, &id, false, 1), T0 + 20),
        only(&BOB)
    );
    assert_eq!(w.l.record_count(), records + 1);
    assert_eq!(w.balance(&BOB), before - FEE);
    assert_eq!(w.settle(T0 + 20), 1);
    assert_eq!(w.balance(&BOB), before - FEE + xcr(45).bits() / 2);
    w.done();
}

#[test]
fn the_status_query_shows_the_schedule_the_vetoes_and_what_a_veto_would_refund() {
    let mut w = World::new("status");
    let (id, pot) = funded(&mut w);
    w.settle(T0 + 10);
    w.ok(&veto_req(&ALICE, &id, false, 1), T0 + 20);
    let ask = |w: &mut World, backer: Option<Address>| {
        execute_contract_rpc_at(
            &crate::test_chain(),
            &NodeRpcRequest::GetMilestonePledge {
                group_pledge_id: id,
                backer,
            },
            &mut w.l,
            &mut BTreeMap::new(),
            &mut 0i64,
            &crate::test_genesis_rules(),
            T0 + 30,
        )
        .unwrap()
    };
    let amounts = tranche_amounts(pot, &schedule());
    let (resp, mutated) = ask(&mut w, Some(addr(&BOB)));
    assert!(!mutated);
    let NodeRpcResponse::MilestonePledgeStatus {
        found,
        status,
        tranches,
        released_tranches,
        total_pledged,
        released_amount,
        held_amount,
        backer_count,
        veto_count,
        veto_weight,
        veto_refund,
        backer_pledged,
        backer_vetoed,
        backer_refund,
        backer_owed,
        ..
    } = resp
    else {
        panic!("unexpected {resp:?}")
    };
    assert!(found);
    assert_eq!(status, MILESTONE_FUNDED);
    assert_eq!(
        tranches,
        schedule()
            .iter()
            .zip(&amounts)
            .map(|(t, a)| (t.share_bps, t.unlock_unix, *a))
            .collect::<Vec<_>>()
    );
    assert_eq!(released_tranches, 1);
    assert_eq!(total_pledged, pot);
    assert_eq!(released_amount, amounts[0]);
    let unreleased = bits(pot.bits() - amounts[0].bits());
    assert_eq!(held_amount, unreleased);
    assert_eq!((backer_count, veto_count), (2, 1));
    assert_eq!(veto_weight, xcr(10).checked_add(bits(3)).unwrap());
    assert_eq!(veto_refund, unreleased);
    assert_eq!(backer_pledged, xcr(30).checked_add(bits(4)).unwrap());
    assert!(!backer_vetoed);
    let split = pro_rata_refund(unreleased, &w.pledge(&id).pledges).unwrap();
    assert!(split.contains(&(addr(&BOB), backer_refund)));
    assert_eq!(backer_owed, Amount::ZERO);

    // A pledge the node does not hold.
    let (resp, _) = execute_contract_rpc_at(
        &crate::test_chain(),
        &NodeRpcRequest::GetMilestonePledge {
            group_pledge_id: Hash32::from_bytes([9; 32]),
            backer: None,
        },
        &mut w.l,
        &mut BTreeMap::new(),
        &mut 0i64,
        &crate::test_genesis_rules(),
        T0,
    )
    .unwrap();
    assert!(matches!(
        resp,
        NodeRpcResponse::MilestonePledgeStatus { found: false, .. }
    ));
    w.done();
}

#[test]
fn a_plain_pledge_works_as_before_beside_a_milestone_pledge() {
    let mut w = World::new("plain");
    let milestone = w.create(xcr(40), 1);
    let (creator, creator_pubkey, plain, sig65) = sign_group_pledge_create(
        &crate::test_chain(),
        &CREATOR,
        &addr(&BEN),
        "Plain",
        xcr(40),
        DEADLINE,
        bits(FEE),
        [1; 16],
    )
    .unwrap();
    assert_ne!(plain, milestone);
    w.ok(
        &NodeRpcRequest::CreateGroupPledge {
            group_pledge_id: plain,
            creator,
            creator_pubkey,
            beneficiary: addr(&BEN),
            title: "Plain".to_owned(),
            goal_amount: xcr(40),
            deadline_unix: DEADLINE,
            fee: bits(FEE),
            salt: [1; 16],
            sig65,
        },
        T0,
    );
    // The same join request reaches each kind of pledge by its id.
    w.ok(&join_req(&ALICE, &plain, xcr(10), 1), T0 + 10);
    w.ok(&join_req(&BOB, &plain, xcr(30), 1), T0 + 10);
    w.ok(&join_req(&ALICE, &milestone, xcr(10), 2), T0 + 10);
    assert_eq!(w.l.group_pledges[&plain].pledges.len(), 2);
    assert_eq!(w.l.group_pledges[&plain].status, 0);
    assert_eq!(w.pledge(&milestone).pledges, vec![(addr(&ALICE), xcr(10))]);
    assert_eq!(w.locked(), xcr(50).bits());

    // Seal-time settlement never touches a plain pledge: it still waits for its finalize,
    // and that still pays the whole pot at once.
    assert_eq!(w.settle(T0 + 10), 0);
    assert_eq!(w.balance(&BEN), 0);
    w.ok(
        &NodeRpcRequest::FinalizeGroupPledge {
            group_pledge_id: plain,
        },
        T0 + 11,
    );
    assert_eq!(w.balance(&BEN), xcr(40).bits());
    assert_eq!(w.l.group_pledges[&plain].status, 1);
    assert_eq!(w.locked(), xcr(10).bits());
    w.reopen_and_compact();
    w.done();
}

/// A plain pledge that missed its goal cannot be topped up after its deadline and then paid
/// out: from the deadline on it only refunds.
#[test]
fn a_plain_pledge_takes_no_backers_from_its_deadline_on() {
    let mut w = World::new("plain_late");
    let (creator, creator_pubkey, plain, sig65) = sign_group_pledge_create(
        &crate::test_chain(),
        &CREATOR,
        &addr(&BEN),
        "Late",
        xcr(40),
        DEADLINE,
        bits(FEE),
        [2; 16],
    )
    .unwrap();
    w.ok(
        &NodeRpcRequest::CreateGroupPledge {
            group_pledge_id: plain,
            creator,
            creator_pubkey,
            beneficiary: addr(&BEN),
            title: "Late".to_owned(),
            goal_amount: xcr(40),
            deadline_unix: DEADLINE,
            fee: bits(FEE),
            salt: [2; 16],
            sig65,
        },
        T0,
    );
    w.ok(&join_req(&ALICE, &plain, xcr(10), 1), DEADLINE - 1);
    let alice_before = w.balance(&ALICE);
    w.refused(
        &join_req(&BOB, &plain, xcr(30), 1),
        DEADLINE,
        "deadline has passed",
    );
    assert_eq!(w.l.group_pledges[&plain].pledges.len(), 1);
    w.ok(
        &NodeRpcRequest::FinalizeGroupPledge {
            group_pledge_id: plain,
        },
        DEADLINE,
    );
    assert_eq!(w.l.group_pledges[&plain].status, 2);
    assert_eq!(w.balance(&BEN), 0);
    assert_eq!(w.balance(&ALICE), alice_before + xcr(10).bits());
    w.done();
}

#[test]
fn the_veto_refund_of_the_largest_pledge_fits_its_records() {
    let mut w = World::new("largest");
    // 500 backers, the most a pledge takes: Alice and 499 others whose pledges differ by a
    // few bits, so that the pro-rata split leaves bits over. The 499 are written into the
    // ledger directly; signing 499 joins would test nothing more.
    let mut others = Vec::new();
    for n in 0..(MAX_PLEDGE_BACKERS as u64 - 1) {
        let key = xcr_crypto::PublicKey {
            scheme: xcr_crypto::SignatureScheme::PocketSchnorr25519,
            merkle_root: xcr_crypto::domain_hash("XCR.TEST.MILESTONE.BACKER", &[&n.to_le_bytes()]),
        };
        w.l.append_nosync(WalRecord::UpsertPocket {
            address: key.to_address(),
            public_key: key,
            state: PocketState::new(Amount::ZERO, xcr(10)),
        })
        .unwrap();
        others.push((key.to_address(), bits(50_003 + 7 * n)));
    }
    w.l.flush_wal().unwrap();
    others.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let others_total: u64 = others.iter().map(|(_, a)| a.bits()).sum();
    let goal = bits(3 * others_total + 12_345);
    let (create, id) = create_req(goal, &schedule(), DEADLINE, 1);
    w.ok(&create, T0);
    let inject = |w: &mut World, edit: &dyn Fn(&mut StoredMilestonePledge)| {
        let mut pledge = w.pledge(&id).clone();
        edit(&mut pledge);
        w.l.append(WalRecord::UpsertMilestonePledge {
            tx_id: id,
            pledge,
            pocket_updates: Vec::new(),
            fee_burned: Amount::ZERO,
        })
        .unwrap();
    };
    inject(&mut w, &|p| p.pledges = others.clone());
    // The 499 pledges are money the ledger now holds that it did not hold before.
    w.start += u128::from(others_total);
    w.check();

    // Alice is the 500th backer. A 501st is refused; Alice may still add to her pledge, and
    // her second join reaches the goal.
    w.ok(&join_req(&ALICE, &id, bits(others_total), 1), T0 + 5);
    assert_eq!(w.pledge(&id).pledges.len(), MAX_PLEDGE_BACKERS);
    w.refused(&join_req(&MALLORY, &id, bits(1), 1), T0 + 6, "500 backers");
    w.ok(
        &join_req(&ALICE, &id, bits(others_total + 12_345), 2),
        T0 + 7,
    );
    assert_eq!(w.pledge(&id).status, MILESTONE_FUNDED);
    assert_eq!(w.pledge(&id).total_pledged(), goal);
    assert_eq!(w.settle(T0 + 7), 1);
    let first = tranche_amounts(goal, &schedule())[0];
    assert_eq!(w.balance(&BEN), first.bits());

    // All 499 others have vetoed: a third of the weight, so nothing has happened yet. Alice's
    // veto is the 500th and passes.
    inject(&mut w, &|p| {
        p.vetoes = others.iter().map(|(a, _)| *a).collect()
    });
    assert_eq!(w.settle(T0 + 8), 0);
    w.ok(&veto_req(&ALICE, &id, false, 1), T0 + 9);
    let vetoed = w.pledge(&id).clone();
    assert_eq!(vetoed.status, MILESTONE_VETOED);
    assert_eq!(vetoed.vetoes.len(), MAX_PLEDGE_BACKERS);
    assert_eq!(vetoed.owed.len(), MAX_PLEDGE_BACKERS);
    let unreleased = bits(goal.bits() - first.bits());
    assert_eq!(
        vetoed.owed,
        pro_rata_refund(unreleased, &vetoed.pledges).unwrap()
    );
    assert_eq!(
        vetoed.owed.iter().map(|(_, a)| a.bits()).sum::<u64>(),
        unreleased.bits()
    );
    // The record that decided the refund: the whole pledge with 500 backers, 500 vetoes and
    // 500 refunds owed. It is far below the log's 16 MiB payload limit and reads back whole.
    let decided = WalRecord::UpsertMilestonePledge {
        tx_id: id,
        pledge: vetoed.clone(),
        pocket_updates: vec![(addr(&ALICE), bits(w.balance(&ALICE)))],
        fee_burned: Amount::ZERO,
    };
    assert!(decided.payload_size_hint() < 64 * 1024);
    assert_eq!(
        WalRecord::from_tagged_bytes(&decided.to_tagged_bytes()),
        Some(decided)
    );
    assert!(vetoed.owed.len() < xcr_storage::MAX_WAL_COLLECTION_ITEMS);
    // While the refunds are owed the pledge is live, so compaction and catch-up sync carry
    // it. Its snapshot record fits the largest contract record a sync item may hold.
    let snapshot: Vec<WalRecord> =
        w.l.contract_snapshot_records(Some(id))
            .into_iter()
            .filter(|r| matches!(r, WalRecord::UpsertMilestonePledge { .. }))
            .collect();
    assert_eq!(snapshot.len(), 1);
    let synced = snapshot[0].to_tagged_bytes();
    assert!(synced.len() <= xcr_net::p2p::MAX_SYNC_CONTRACT_RECORD_BYTES);
    assert!(
        matches!(WalRecord::from_tagged_bytes(&synced), Some(WalRecord::UpsertMilestonePledge { pledge, .. }) if pledge == vetoed)
    );
    w.reopen_and_compact();

    // One settlement record credits all 500 Pockets, each with exactly its share.
    let alice_before = w.balance(&ALICE);
    let records = w.l.record_count();
    assert_eq!(w.settle(T0 + 9), 1);
    assert_eq!(w.l.record_count(), records + 1);
    let mut paid = 0u64;
    for (backer, share) in &vetoed.owed {
        let before = if *backer == addr(&ALICE) {
            alice_before
        } else {
            0
        };
        assert_eq!(
            w.l.pockets[backer].state.balance.bits(),
            before + share.bits()
        );
        paid += share.bits();
    }
    assert_eq!(paid, unreleased.bits());
    let paid_record = WalRecord::UpsertMilestonePledge {
        tx_id: id,
        pledge: w.pledge(&id).clone(),
        pocket_updates: vetoed.owed.clone(),
        fee_burned: Amount::ZERO,
    };
    assert!(paid_record.payload_size_hint() < 64 * 1024);
    assert_eq!(w.locked(), 0);
    assert!(!w.pledge(&id).is_live());
    assert_eq!(w.balance(&BEN), first.bits());
    w.reopen_and_compact();
    w.done();
}

fn plain_create_req(
    seed: &[u8; 32],
    deadline: u64,
    fee: Amount,
    salt: u8,
) -> (NodeRpcRequest, Hash32) {
    let (creator, creator_pubkey, id, sig65) = sign_group_pledge_create(
        &crate::test_chain(),
        seed,
        &addr(&BEN),
        "Plain",
        xcr(5),
        deadline,
        fee,
        [salt; 16],
    )
    .unwrap();
    (
        NodeRpcRequest::CreateGroupPledge {
            group_pledge_id: id,
            creator,
            creator_pubkey,
            beneficiary: addr(&BEN),
            title: "Plain".to_owned(),
            goal_amount: xcr(5),
            deadline_unix: deadline,
            fee,
            salt: [salt; 16],
            sig65,
        },
        id,
    )
}

/// Creating a pledge of either kind costs the creator the network's minimum fee, taken by the
/// record that creates it; a plain pledge's deadline must be in the future and at most a year
/// away.
#[test]
fn creating_a_pledge_costs_the_fee_and_its_deadline_is_bounded() {
    let mut w = World::new("create_fee");
    let year = xcr_contracts::group_pledges::MAX_GROUP_PLEDGE_SPAN_SECS;
    // Below the minimum fee, or from a Pocket that cannot pay it: refused.
    let (cheap, _) = plain_create_req(&CREATOR, DEADLINE, bits(FEE - 1), 1);
    w.refused(&cheap, T0, "fee below");
    let (broke, _) = plain_create_req(&BEN, DEADLINE, bits(FEE), 1);
    w.refused(&broke, T0, "insufficient creator balance");
    // A deadline already passed, or more than a year away: refused.
    let (past, _) = plain_create_req(&CREATOR, T0, bits(FEE), 2);
    w.refused(&past, T0, "at most a year away");
    let (far, _) = plain_create_req(&CREATOR, T0 + year + 1, bits(FEE), 3);
    w.refused(&far, T0, "at most a year away");
    let (forever, _) = plain_create_req(&CREATOR, u64::MAX, bits(FEE), 4);
    w.refused(&forever, T0, "at most a year away");
    // Exactly a year away, paying the fee: created, and the creator paid it.
    let before = w.balance(&CREATOR);
    let (ok, id) = plain_create_req(&CREATOR, T0 + year, bits(FEE), 5);
    w.ok(&ok, T0);
    assert!(w.l.group_pledges.contains_key(&id));
    assert_eq!(w.balance(&CREATOR), before - FEE);
    // The same request again is answered as done and charges nothing more.
    let (_, _, mutated) = w.run(&ok, T0 + 1);
    assert!(!mutated);
    assert_eq!(w.balance(&CREATOR), before - FEE);
    // A milestone pledge costs the fee too.
    let (m, _) = create_req(xcr(40), &schedule(), DEADLINE, 7);
    w.ok(&m, T0);
    assert_eq!(w.balance(&CREATOR), before - 2 * FEE);
    w.reopen_and_compact();
    w.done();
}

/// `ListMilestonePledges` lists the pledges an address created, receives or backs, with how
/// it takes part, open ones before funded ones, and nothing for an address in none (R1).
#[test]
fn the_list_query_finds_every_pledge_an_address_takes_part_in() {
    let mut w = World::new("list");
    let (funded_id, _) = funded(&mut w);
    let open_id = w.create(xcr(40), 2);
    w.ok(&join_req(&ALICE, &open_id, xcr(1), 2), T0 + 10);
    let list = |w: &mut World, who: &[u8; 32]| {
        let (resp, mutated) = execute_contract_rpc_at(
            &crate::test_chain(),
            &NodeRpcRequest::ListMilestonePledges { address: addr(who) },
            &mut w.l,
            &mut BTreeMap::new(),
            &mut 0i64,
            &crate::test_genesis_rules(),
            T0 + 20,
        )
        .unwrap();
        assert!(!mutated);
        let NodeRpcResponse::MilestonePledgeList { pledges, truncated } = resp else {
            panic!("unexpected {resp:?}")
        };
        assert!(!truncated);
        pledges
            .into_iter()
            .map(|(id, _, status, relation)| (id, status, relation))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        list(&mut w, &CREATOR),
        vec![
            (open_id, MILESTONE_OPEN, 1),
            (funded_id, MILESTONE_FUNDED, 1)
        ]
    );
    assert_eq!(
        list(&mut w, &BEN),
        vec![
            (open_id, MILESTONE_OPEN, 2),
            (funded_id, MILESTONE_FUNDED, 2)
        ]
    );
    assert_eq!(
        list(&mut w, &ALICE),
        vec![
            (open_id, MILESTONE_OPEN, 4),
            (funded_id, MILESTONE_FUNDED, 4)
        ]
    );
    assert_eq!(list(&mut w, &BOB), vec![(funded_id, MILESTONE_FUNDED, 4)]);
    assert!(list(&mut w, &MALLORY).is_empty());
    w.done();
}
