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

//! Handle release and expiry through the node's own handlers and its seal step
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #9).

use super::*;
use std::fs;
use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::onchain_names::{
    sign_handle_register, sign_handle_release, sign_handle_transfer,
};
use xcr_types::{EpochId, PocketState};

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB2; 32];
const CAROL: [u8; 32] = [0xC3; 32];
/// Seal time of epoch 0 in these tests; epoch `n` seals `n` minutes later.
const T0: u64 = 1_800_000_000;

fn rules() -> ProtocolRules {
    crate::test_genesis_rules()
}

fn addr(seed: &[u8; 32]) -> Address {
    xcr_contracts::keys::pocket_keypair(seed).address()
}

fn seal_time(epoch: u64) -> u64 {
    T0 + epoch * 60
}

/// Epochs without activity, grace included, before an empty wallet's handle is freed.
fn inactive() -> u64 {
    rules().handle_expiry.total_epochs()
}

/// The first daily sweep at or after `epoch`.
fn sweep_at_or_after(epoch: u64) -> u64 {
    epoch.div_ceil(HANDLE_SWEEP_EVERY_EPOCHS) * HANDLE_SWEEP_EVERY_EPOCHS
}

/// A ledger at epoch 1 with Pockets for the given `(seed, balance)` pairs.
fn ledger_with(
    name: &str,
    pockets: &[([u8; 32], Amount)],
) -> (PersistentLedger, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("xcr_handle_expiry_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut ledger = PersistentLedger::open(dir.join("ledger.wal")).unwrap();
    let total = pockets
        .iter()
        .fold(Amount::ZERO, |acc, (_, b)| acc.saturating_add(*b));
    advance_to(&mut ledger, 1, total);
    for (seed, balance) in pockets {
        let kp = xcr_contracts::keys::pocket_keypair(seed);
        ledger
            .append(WalRecord::UpsertPocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(*balance, Amount::from_credits(100).unwrap()),
            })
            .unwrap();
    }
    (ledger, dir)
}

/// Records the settlement of `epoch`, so operations run after it see that epoch.
fn advance_to(ledger: &mut PersistentLedger, epoch: u64, minted: Amount) {
    ledger
        .append(WalRecord::RecordEpochSettlement {
            epoch: EpochId(epoch),
            minted_emission: minted,
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        })
        .unwrap();
}

/// Runs `req` through the node's handler under `rules` at seal time `now`:
/// `(accepted, changed anything, message)`.
fn run(
    ledger: &mut PersistentLedger,
    req: &NodeRpcRequest,
    rules: &ProtocolRules,
    now: u64,
) -> (bool, bool, String) {
    let mut fees = 0i64;
    let (resp, mutated) =
        execute_exchange_and_polls_rpc_at(&crate::test_chain(), req, ledger, &mut fees, rules, now)
            .unwrap();
    let NodeRpcResponse::ContractReceipt {
        accepted, message, ..
    } = resp
    else {
        panic!("expected a receipt, got {resp:?}");
    };
    (accepted, mutated, message)
}

fn register(seed: &[u8; 32], handle: &str) -> NodeRpcRequest {
    let uri = "address/private:test";
    let (name, owner, pk, fee, tx_id, sig65) =
        sign_handle_register(&crate::test_chain(), seed, handle, uri).unwrap();
    NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id,
        normalized_name: name,
        actor: owner,
        actor_pubkey: pk,
        target_owner: owner,
        stealth_uri: uri.to_owned(),
        fee,
        salt: [0; 16],
        sig65,
    }
}

fn transfer(seed: &[u8; 32], handle: &str, to: Address, uri: &str, salt: u8) -> NodeRpcRequest {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (name, actor, pk, tx_id, sig65) = sign_handle_transfer(
        &crate::test_chain(),
        seed,
        handle,
        &to,
        uri,
        fee,
        [salt; 16],
    )
    .unwrap();
    NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: true,
        tx_id,
        normalized_name: name,
        actor,
        actor_pubkey: pk,
        target_owner: to,
        stealth_uri: uri.to_owned(),
        fee,
        salt: [salt; 16],
        sig65,
    }
}

fn release(seed: &[u8; 32], handle: &str, salt: u8) -> NodeRpcRequest {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (name, owner, owner_pubkey, tx_id, sig65) =
        sign_handle_release(&crate::test_chain(), seed, handle, fee, [salt; 16]).unwrap();
    NodeRpcRequest::ReleaseHandle {
        tx_id,
        normalized_name: name,
        owner,
        owner_pubkey,
        fee,
        salt: [salt; 16],
        sig65,
    }
}

/// `(owner, owner_since_epoch)` of `handle` as the node's lookup reply gives it, if registered.
fn resolve(ledger: &mut PersistentLedger, handle: &str) -> Option<(Address, u64)> {
    let mut fees = 0i64;
    let (resp, _) = execute_exchange_and_polls_rpc(
        &NodeRpcRequest::ResolveHandle {
            name: handle.to_owned(),
        },
        ledger,
        &mut fees,
    )
    .unwrap();
    match resp {
        NodeRpcResponse::HandleResolution {
            found: true,
            owner,
            owner_since_epoch,
            ..
        } => Some((owner, owner_since_epoch)),
        NodeRpcResponse::HandleResolution { found: false, .. } => None,
        other => panic!("expected a handle resolution, got {other:?}"),
    }
}

/// The seal step that moves the network to `epoch` frees handles under `rules`.
fn seal_into(ledger: &mut PersistentLedger, rules: &ProtocolRules, epoch: u64) -> Vec<String> {
    release_abandoned_handles_at_epoch(rules, ledger, epoch, seal_time(epoch)).unwrap()
}

/// Proves CLAIM-SAFE-09b: a wallet with funds keeps its handle however long it sleeps, while the
/// handle of an empty wallet with no signed activity is freed only once five years and the grace
/// period have passed, and can then be registered by someone else.
#[test]
fn a_funded_dormant_wallet_keeps_its_handle_and_an_empty_one_frees_it_after_five_years_and_grace() {
    let fee = registration_fee_for_handle("bobby");
    let (mut ledger, dir) = ledger_with(
        "dormant",
        &[
            (ALICE, Amount::from_credits(5).unwrap()),
            (BOB, fee),
            (CAROL, Amount::from_credits(5).unwrap()),
        ],
    );
    let r = rules();
    assert_eq!(
        r.handle_expiry.dormancy_epochs,
        xcr_contracts::onchain_names::DEFAULT_HANDLE_LEASE_EPOCHS
    );
    assert_eq!(
        r.handle_expiry.grace_epochs,
        xcr_contracts::onchain_names::DEFAULT_HANDLE_GRACE_EPOCHS
    );
    assert!(
        run(
            &mut ledger,
            &register(&ALICE, "@alice_cold.xcr"),
            &r,
            seal_time(1)
        )
        .0
    );
    assert!(run(&mut ledger, &register(&BOB, "@bobby.xcr"), &r, seal_time(1)).0);
    // Bob's registration fee emptied his wallet.
    assert!(!ledger.wallet_holds_xcr(&addr(&BOB)));

    // Five years and the grace period are not over at the last daily sweep before them.
    let due = 1 + inactive();
    let last_before = sweep_at_or_after(due) - HANDLE_SWEEP_EVERY_EPOCHS;
    assert!(last_before < due);
    assert!(seal_into(&mut ledger, &r, last_before).is_empty());
    assert_eq!(resolve(&mut ledger, "@bobby.xcr"), Some((addr(&BOB), 1)));

    // Only daily seals look, and the practice network's genesis rules never free a handle.
    let first_due = sweep_at_or_after(due);
    assert!(seal_into(&mut ledger, &r, first_due + 1).is_empty());
    let practice_v1 = *RuleSchedule::for_network(NetworkProfile::TestnetBeta).rules_at(EpochId(0));
    assert!(seal_into(&mut ledger, &practice_v1, first_due).is_empty());

    // From then on the empty wallet's handle is freed; the funded wallet keeps its own.
    assert_eq!(
        seal_into(&mut ledger, &r, first_due),
        vec!["bobby".to_owned()]
    );
    assert_eq!(resolve(&mut ledger, "@bobby.xcr"), None);
    assert_eq!(
        resolve(&mut ledger, "@alice_cold.xcr"),
        Some((addr(&ALICE), 1))
    );
    let decades = sweep_at_or_after(1 + 20 * inactive());
    assert!(seal_into(&mut ledger, &r, decades).is_empty());
    assert_eq!(
        resolve(&mut ledger, "@alice_cold.xcr"),
        Some((addr(&ALICE), 1))
    );

    // The freed name is open again, and the lookup shows it changed owner just now.
    advance_to(&mut ledger, decades, Amount::ZERO);
    let (ok, _, msg) = run(
        &mut ledger,
        &register(&CAROL, "@bobby.xcr"),
        &r,
        seal_time(decades),
    );
    assert!(ok, "{msg}");
    assert_eq!(
        resolve(&mut ledger, "@bobby.xcr"),
        Some((addr(&CAROL), decades))
    );
    let _ = fs::remove_dir_all(dir);
}

/// Proves CLAIM-SAFE-09b: an empty wallet that signed something recently keeps its handle, and
/// loses it only five years and the grace period after that latest activity. Moving a handle
/// to a new stealth address is activity but no change of owner; a transfer is.
#[test]
fn an_empty_wallet_with_recent_signed_activity_keeps_its_handle() {
    let reg_fee = registration_fee_for_handle("bobby");
    let base_fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (mut ledger, dir) = ledger_with(
        "recent",
        &[
            (BOB, reg_fee.saturating_add(base_fee)),
            (CAROL, Amount::from_credits(5).unwrap()),
        ],
    );
    let r = rules();
    assert!(run(&mut ledger, &register(&BOB, "@bobby.xcr"), &r, seal_time(1)).0);

    // Four years on, Bob moves the handle to a new stealth address: a signed operation, paid
    // from his Pocket in the seal of that epoch, which spends his last bits.
    let year4 = 4 * 525_600;
    advance_to(&mut ledger, year4, Amount::ZERO);
    ledger
        .append(WalRecord::OpenSeal {
            epoch: EpochId(year4),
            time_unix: seal_time(year4),
        })
        .unwrap();
    let (ok, _, msg) = run(
        &mut ledger,
        &transfer(&BOB, "@bobby.xcr", addr(&BOB), "address/private:new", 1),
        &r,
        seal_time(year4),
    );
    assert!(ok, "{msg}");
    assert!(!ledger.wallet_holds_xcr(&addr(&BOB)));
    // Still Bob's since epoch 1: no change of owner to warn about.
    assert_eq!(resolve(&mut ledger, "@bobby.xcr"), Some((addr(&BOB), 1)));

    // Five years and grace after registering, the wallet is empty but was active a year ago.
    let after_registration = sweep_at_or_after(1 + inactive());
    assert!(seal_into(&mut ledger, &r, after_registration).is_empty());
    assert_eq!(resolve(&mut ledger, "@bobby.xcr"), Some((addr(&BOB), 1)));

    // Five years and grace after that activity, it is freed.
    let after_activity = sweep_at_or_after(year4 + inactive() + HANDLE_SWEEP_EVERY_EPOCHS);
    assert_eq!(
        seal_into(&mut ledger, &r, after_activity),
        vec!["bobby".to_owned()]
    );

    // Carol registers it, then hands it to Alice: each change of owner moves the epoch.
    advance_to(&mut ledger, after_activity, Amount::ZERO);
    assert!(
        run(
            &mut ledger,
            &register(&CAROL, "@bobby.xcr"),
            &r,
            seal_time(after_activity)
        )
        .0
    );
    let alice = xcr_contracts::keys::pocket_keypair(&ALICE);
    ledger
        .append(WalRecord::UpsertPocket {
            address: alice.address(),
            public_key: alice.public_key(),
            state: PocketState::new(Amount::ZERO, Amount::from_credits(100).unwrap()),
        })
        .unwrap();
    advance_to(&mut ledger, after_activity + 10, Amount::ZERO);
    let (ok, _, msg) = run(
        &mut ledger,
        &transfer(
            &CAROL,
            "@bobby.xcr",
            alice.address(),
            "address/private:a",
            2,
        ),
        &r,
        seal_time(after_activity + 10),
    );
    assert!(ok, "{msg}");
    assert_eq!(
        resolve(&mut ledger, "@bobby.xcr"),
        Some((alice.address(), after_activity + 10))
    );
    let _ = fs::remove_dir_all(dir);
}

/// Proves CLAIM-SAFE-09b: the owner can release a handle with a signed request, after which
/// anyone may register it; nobody else can release it, a release cannot be replayed, and the
/// practice network refuses releases until its second rule entry.
#[test]
fn an_owner_can_release_its_handle_and_nobody_else_can() {
    let (mut ledger, dir) = ledger_with(
        "release",
        &[
            (ALICE, Amount::from_credits(5).unwrap()),
            (BOB, Amount::from_credits(5).unwrap()),
            (CAROL, Amount::from_credits(5).unwrap()),
        ],
    );
    let r = rules();
    let now = seal_time(1);
    assert!(run(&mut ledger, &register(&ALICE, "@alice.xcr"), &r, now).0);

    // Bob signs a release of Alice's handle: refused, with or without naming her as owner.
    let (ok, mutated, msg) = run(&mut ledger, &release(&BOB, "@alice.xcr", 1), &r, now);
    assert!(!ok && !mutated, "{msg}");
    let NodeRpcRequest::ReleaseHandle {
        tx_id,
        normalized_name,
        owner_pubkey,
        fee,
        salt,
        sig65,
        ..
    } = release(&BOB, "@alice.xcr", 2)
    else {
        unreachable!()
    };
    let forged = NodeRpcRequest::ReleaseHandle {
        tx_id,
        normalized_name,
        owner: addr(&ALICE),
        owner_pubkey,
        fee,
        salt,
        sig65,
    };
    let (ok, mutated, msg) = run(&mut ledger, &forged, &r, now);
    assert!(!ok && !mutated, "{msg}");
    assert_eq!(resolve(&mut ledger, "@alice.xcr"), Some((addr(&ALICE), 1)));

    // The practice network's genesis rules have no release request.
    let practice_v1 = *RuleSchedule::for_network(NetworkProfile::TestnetBeta).rules_at(EpochId(0));
    let (ok, mutated, msg) = run(
        &mut ledger,
        &release(&ALICE, "@alice.xcr", 3),
        &practice_v1,
        now,
    );
    assert!(!ok && !mutated, "{msg}");

    // Alice releases it and pays the base fee.
    let before = ledger.pockets[&addr(&ALICE)].state.balance;
    let accounted = ledger.total_live_accounted_bits();
    let ok_release = release(&ALICE, "@alice.xcr", 4);
    let (ok, mutated, msg) = run(&mut ledger, &ok_release, &r, now);
    assert!(ok && mutated, "{msg}");
    assert_eq!(resolve(&mut ledger, "@alice.xcr"), None);
    assert_eq!(
        ledger.pockets[&addr(&ALICE)].state.balance,
        before
            .checked_sub(Amount::from_bits(MIN_BASE_FEE_BITS))
            .unwrap()
    );
    assert!(ledger.total_live_accounted_bits() <= accounted);

    // The same release again changes nothing, even after Bob takes the name.
    assert!(run(&mut ledger, &register(&BOB, "@alice.xcr"), &r, now).0);
    let (_, mutated, _) = run(&mut ledger, &ok_release, &r, now);
    assert!(!mutated);
    assert_eq!(resolve(&mut ledger, "@alice.xcr"), Some((addr(&BOB), 1)));
    let _ = fs::remove_dir_all(dir);
}
