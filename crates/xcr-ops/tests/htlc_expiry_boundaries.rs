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

//! The HTLC expiry boundary, checked one second either side. Every node judges an HTLC at the
//! time of the seal that lists the operation (`Ctx::now_unix`), so the rule must leave no
//! moment where both a claim and a refund are possible, or where neither is:
//! - a claim (with the right preimage) is accepted while `now < expiry`, and never after;
//! - a refund is accepted once `now >= expiry`, and never before;
//! - a lock is refused unless its expiry is in the future.
//!
//! Whatever runs first wins: once claimed an HTLC cannot be refunded, and once refunded it
//! cannot be claimed, at any later time. The boundary does not depend on the rules in force,
//! so it holds across epochs and rule changes.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::htlc_offers::{generate_htlc_secret, sign_htlc_lock};
use xcr_contracts::keys::pocket_keypair;
use xcr_ops::{Ctx, Outcome};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{Amount, EpochId, Hash32, PocketState};
use xcr_wire::rpc::NodeRpcRequest;

const LOCKED_AT: u64 = 1_800_000_000;
const EXPIRY: u64 = LOCKED_AT + 3_600;
const SENDER_SEED: [u8; 32] = [1; 32];
const RECIPIENT_SEED: [u8; 32] = [2; 32];
const SECRET_SEED: [u8; 32] = [9; 32];

fn ctx_at(now_unix: u64, epoch: u64) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx::new(schedule.rules_at(EpochId(epoch)), now_unix)
}

fn funded_state() -> LedgerState {
    let mut state = LedgerState::new();
    for seed in [SENDER_SEED, RECIPIENT_SEED] {
        let kp = pocket_keypair(&seed);
        state.apply_in_memory(
            WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            },
            true,
        );
    }
    state
}

fn lock_request(expiry_unix: u64, fee: Amount) -> NodeRpcRequest {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let recipient = pocket_keypair(&RECIPIENT_SEED).address();
    let (_, hashlock) = generate_htlc_secret(&SECRET_SEED);
    let amount = Amount::from_credits(5).unwrap();
    let salt = [7; 16];
    let (sender, sender_pubkey, escrow_id, sig65) = sign_htlc_lock(
        &chain,
        &SENDER_SEED,
        &recipient,
        amount,
        fee,
        &hashlock,
        expiry_unix,
        salt,
    );
    NodeRpcRequest::LockHtlc {
        escrow_id,
        sender,
        sender_pubkey,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix,
        salt,
        sig65,
    }
}

/// Runs `req` at `now_unix` under the rules of `epoch` and applies what it writes. True if it
/// wrote anything.
fn run(state: &mut LedgerState, req: &NodeRpcRequest, now_unix: u64, epoch: u64) -> bool {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    match xcr_ops::execute(&chain, req, state, &ctx_at(now_unix, epoch))
        .expect("xcr-ops handles HTLC requests")
    {
        Outcome::Write(change) => {
            for record in change.records {
                state.apply_in_memory(record, true);
            }
            true
        }
        Outcome::Answer(_) => false,
    }
}

/// A ledger with one open HTLC expiring at [`EXPIRY`], and its escrow id.
fn locked() -> (LedgerState, Hash32) {
    let mut state = funded_state();
    let fee = ctx_at(LOCKED_AT, 0).min_fee;
    let req = lock_request(EXPIRY, fee);
    let NodeRpcRequest::LockHtlc { escrow_id, .. } = req else {
        unreachable!()
    };
    assert!(run(&mut state, &req, LOCKED_AT, 0), "the lock is accepted");
    (state, escrow_id)
}

fn claim(escrow_id: Hash32) -> NodeRpcRequest {
    let (preimage, _) = generate_htlc_secret(&SECRET_SEED);
    NodeRpcRequest::ClaimHtlc {
        escrow_id,
        preimage,
    }
}

fn refund(escrow_id: Hash32) -> NodeRpcRequest {
    NodeRpcRequest::RefundHtlc { escrow_id }
}

fn status(state: &LedgerState, escrow_id: &Hash32) -> u8 {
    state.htlcs[escrow_id].status
}

/// Whether a claim, and separately a refund, of a fresh HTLC would be accepted at `now` under
/// the rules of `epoch`.
fn claimable_refundable(now: u64, epoch: u64) -> (bool, bool) {
    let (mut state, id) = locked();
    let claimed = run(&mut state, &claim(id), now, epoch);
    let (mut state, id) = locked();
    let refunded = run(&mut state, &refund(id), now, epoch);
    (claimed, refunded)
}

/// At every second around the expiry exactly one of claim and refund is possible: claim
/// strictly before it, refund from it on. The same under the rules of later epochs, so a rule
/// change between the lock and its settlement moves neither side of the boundary.
#[test]
fn claim_and_refund_never_overlap_and_never_leave_a_gap() {
    for epoch in [0, 1, 1_000, 1_000_000] {
        for (now, claim_ok) in [
            (LOCKED_AT, true),
            (EXPIRY - 1, true),
            (EXPIRY, false),
            (EXPIRY + 1, false),
            (EXPIRY + 86_400, false),
        ] {
            let at = now as i64 - EXPIRY as i64;
            assert_eq!(
                claimable_refundable(now, epoch),
                (claim_ok, !claim_ok),
                "claim/refund at expiry{at:+}, epoch {epoch}"
            );
        }
    }
}

/// The first to run wins for good: a claim just before expiry can't be followed by a refund at
/// or after it, and a refund at expiry can't be followed by a claim at any time.
#[test]
fn whichever_runs_first_settles_the_htlc_for_good() {
    let (mut state, id) = locked();
    assert!(run(&mut state, &claim(id), EXPIRY - 1, 0));
    assert_eq!(status(&state, &id), 1);
    for now in [EXPIRY - 1, EXPIRY, EXPIRY + 1, EXPIRY + 86_400] {
        assert!(
            !run(&mut state, &refund(id), now, 0),
            "no refund after a claim"
        );
        assert!(
            !run(&mut state, &claim(id), now, 0),
            "a second claim writes nothing"
        );
    }
    assert_eq!(status(&state, &id), 1);

    let (mut state, id) = locked();
    assert!(run(&mut state, &refund(id), EXPIRY, 0));
    assert_eq!(status(&state, &id), 2);
    for now in [EXPIRY - 1, EXPIRY, EXPIRY + 1] {
        assert!(
            !run(&mut state, &claim(id), now, 0),
            "no claim after a refund"
        );
        assert!(
            !run(&mut state, &refund(id), now, 0),
            "a second refund writes nothing"
        );
    }
    assert_eq!(status(&state, &id), 2);
}

/// A refund is refused at every time before expiry, however early, and leaves the HTLC open.
#[test]
fn no_refund_before_expiry() {
    let (mut state, id) = locked();
    for now in [LOCKED_AT, LOCKED_AT + 1, EXPIRY - 60, EXPIRY - 1] {
        assert!(!run(&mut state, &refund(id), now, 0));
    }
    assert_eq!(status(&state, &id), 0, "still open");
}

/// A claim with the wrong preimage is refused before expiry and leaves the HTLC refundable.
#[test]
fn a_wrong_preimage_claims_nothing() {
    let (mut state, id) = locked();
    let wrong = NodeRpcRequest::ClaimHtlc {
        escrow_id: id,
        preimage: [0xAA; 32],
    };
    assert!(!run(&mut state, &wrong, EXPIRY - 1, 0));
    assert!(run(&mut state, &refund(id), EXPIRY, 0));
}

/// A lock whose expiry is now or past is refused; one second ahead is accepted.
#[test]
fn a_lock_must_expire_in_the_future() {
    let fee = ctx_at(LOCKED_AT, 0).min_fee;
    for (expiry, ok) in [
        (LOCKED_AT - 1, false),
        (LOCKED_AT, false),
        (LOCKED_AT + 1, true),
    ] {
        let mut state = funded_state();
        let at = expiry as i64 - LOCKED_AT as i64;
        assert_eq!(
            run(&mut state, &lock_request(expiry, fee), LOCKED_AT, 0),
            ok,
            "lock with expiry now{at:+}"
        );
    }
}
