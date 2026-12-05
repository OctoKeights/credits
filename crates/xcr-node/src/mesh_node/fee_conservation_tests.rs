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

//! Fees conserve supply to the bit: every fee a payment or a contract operation charges leaves
//! its Pocket, and is burned in part at once and waits, unsettled, for the rest; the seal pays
//! that rest out to the workers and the Security Endurance Pool and burns nothing more. Supply
//! before is supply after plus what was burned, at every step.

use super::*;
use std::fs;
use xcr_types::FeeSplit;

use xcr_contracts::onchain_names::sign_handle_register;

const ALICE: [u8; 32] = [0xA1; 32];
const BOB: [u8; 32] = [0xB0; 32];
const SEAL_TIME: u64 = 1_800_000_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

/// Where every bit is: what the ledger holds, the fees waiting for the seal and the Endurance
/// Pool; and the supply the ledger counts with what it has burned.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Books {
    held: u128,
    supply: u128,
    burned: u128,
}

fn books(l: &PersistentLedger, fees: i64, pool: &SecurityEndurancePool) -> Books {
    assert!(fees >= 0);
    Books {
        held: l.total_live_accounted_bits() + fees as u128 + pool.balance.bits() as u128,
        supply: l.circulating_supply.bits() as u128,
        burned: l.total_burned.bits() as u128,
    }
}

/// A step that charges a fee: what is held falls by exactly what was burned, and so does the
/// supply; supply before = supply after + burned.
fn assert_fee_step(before: Books, after: Books, what: &str) {
    let burned = after.burned - before.burned;
    assert!(burned > 0, "{what}: burned nothing");
    assert_eq!(before.held, after.held + burned, "{what}: held");
    assert_eq!(before.supply, after.supply + burned, "{what}: supply");
}

/// A payment of 1 XCR from Bob with an odd fee, so its split has rounding to lose.
fn bob_payment(fee: Amount) -> Transaction {
    let kind = TransactionKind::FastTransfer {
        from: xcr_contracts::keys::pocket_keypair(&BOB).address(),
        to_stealth: Address::from_bytes([7; 32]),
        stealth_view_tag: 0,
        amount: xcr(1),
        fee,
        nonce: 0,
        commitment: Hash32::ZERO,
        innocence_nullifier: None,
    };
    Transaction {
        id: tx_signing_digest(&crate::test_chain(), &kind),
        kind,
        signature_bytes: Vec::new(),
    }
}

#[test]
fn every_fee_is_burned_once_and_the_rest_paid_out_by_the_seal_to_the_bit() {
    let dir = std::env::temp_dir().join(format!("xcr_fee_conservation_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut l = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    l.append(WalRecord::RecordEpochSettlement {
        epoch: EpochId(0),
        minted_emission: xcr(300),
        worker_fees: Amount::ZERO,
        burned_fees: Amount::ZERO,
        payouts: Vec::new(),
    })
    .unwrap();
    for (seed, balance) in [(&ALICE, xcr(100)), (&BOB, xcr(200))] {
        let kp = xcr_contracts::keys::pocket_keypair(seed);
        l.append(WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(balance, xcr(50)),
        })
        .unwrap();
    }
    let mut fees = 0i64;
    // A pool already holding money, so the seal drips some of it to the workers.
    let mut pool = SecurityEndurancePool::new();
    pool.deposit(xcr(1_000));
    let start = books(&l, fees, &pool);
    assert_eq!(start.supply + xcr(1_000).bits() as u128, start.held);

    // An instant payment, applied and counted as a node applies a certified one.
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS * 3 + 7);
    let tx = bob_payment(fee);
    assert!(
        apply_finalized_tx_to_wal(&tx, EpochId(0), 20_000, 0, &mut l, &mut BTreeMap::new())
            .unwrap()
    );
    crate::add_unsettled_fee(&mut fees, &FeeSplit::compute(tx.fee()));
    let after_payment = books(&l, fees, &pool);
    assert_fee_step(start, after_payment, "payment");

    // A contract operation that charges a fee: Alice registers a handle.
    let (name, owner, owner_pk, handle_fee, tx_id, sig65) = sign_handle_register(
        &crate::test_chain(),
        &ALICE,
        "@alice.xcr",
        "address/private:t",
    )
    .unwrap();
    let register = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id,
        normalized_name: name,
        actor: owner,
        actor_pubkey: owner_pk,
        target_owner: owner,
        stealth_uri: "address/private:t".to_owned(),
        fee: handle_fee,
        salt: [0u8; 16],
        sig65,
    };
    let (_, mutated, _) = run_contract_request(
        &crate::test_chain(),
        &register,
        &mut l,
        &mut BTreeMap::new(),
        None,
        &mut fees,
        &mut BTreeMap::new(),
        EpochId(0),
        &crate::test_genesis_rules(),
        NetworkProfile::LocalDevnet,
        None,
        SEAL_TIME,
    )
    .unwrap();
    assert!(mutated);
    let after_op = books(&l, fees, &pool);
    assert_fee_step(after_payment, after_op, "handle registration");
    assert_eq!(
        fees as u64,
        FeeSplit::compute(fee).unburned().bits() + FeeSplit::compute(handle_fee).unburned().bits()
    );

    // Cancellable sends: one cancelled inside its window (the money comes back, the fee does
    // not), one settled to Bob after it. Each charge is a fee step; the cancel and the
    // settlement move money and create none.
    let rules = crate::test_genesis_rules();
    let run = |l: &mut PersistentLedger, fees: &mut i64, req: &NodeRpcRequest| {
        let (_, mutated, _) = run_contract_request(
            &crate::test_chain(),
            req,
            l,
            &mut BTreeMap::new(),
            None,
            fees,
            &mut BTreeMap::new(),
            EpochId(0),
            &rules,
            NetworkProfile::LocalDevnet,
            None,
            SEAL_TIME,
        )
        .unwrap();
        assert!(mutated);
    };
    let send = |salt: u8| {
        let s = xcr_contracts::cancellable_sends::sign_cancellable_send(
            &crate::test_chain(),
            &ALICE,
            &xcr_contracts::keys::pocket_keypair(&BOB).address(),
            xcr(5),
            SEAL_TIME + 600,
            Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS + 3),
            [salt; 16],
        )
        .unwrap();
        (
            s.send_id,
            NodeRpcRequest::CreateCancellableSend {
                send_id: s.send_id,
                sender: s.sender,
                sender_pubkey: s.sender_pubkey,
                recipient: s.recipient,
                amount: s.amount,
                cancel_until_unix: s.cancel_until_unix,
                fee: s.fee,
                salt: s.salt,
                sig: s.sig,
            },
        )
    };
    let mut step = after_op;
    for (salt, cancel) in [(1u8, true), (2u8, false)] {
        let (send_id, create) = send(salt);
        run(&mut l, &mut fees, &create);
        let after_send = books(&l, fees, &pool);
        assert_fee_step(step, after_send, "cancellable send");
        if cancel {
            let (sender, sender_pubkey, _, sig) =
                xcr_contracts::cancellable_sends::sign_cancellable_send_cancel(
                    &crate::test_chain(),
                    &ALICE,
                    &send_id,
                );
            let cancel = NodeRpcRequest::CancelCancellableSend {
                send_id,
                sender,
                sender_pubkey,
                sig,
            };
            run(&mut l, &mut fees, &cancel);
        }
        step = books(&l, fees, &pool);
        assert_eq!(step, after_send, "a cancel creates and burns nothing");
    }
    let settled =
        crate::cancellable_sends::settle_due_cancellable_sends(&mut l, &rules, SEAL_TIME + 86_400)
            .unwrap();
    assert_eq!(settled, 1);
    assert_eq!(
        books(&l, fees, &pool),
        step,
        "a settlement creates and burns nothing"
    );
    let after_op = step;

    // The seal settles every unsettled fee: it mints the epoch's emission, burns nothing, and
    // what is held grows by exactly what it minted.
    let mut schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32::from_bytes([0x7a; 32]);
    let r1 = schedule.rules_at(EpochId(1));
    let miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let share = ComputeShare::mine_cpu_share(
        EpochId(1),
        &seed,
        miner.address(),
        None,
        vec![],
        0,
        r1.min_cpu_zero_bits,
        &r1.ponc_vm,
    );
    let sealed = [(share, miner.public_key(), miner.public_key())];
    let (mut epoch, mut epoch_seed) = (EpochId(1), seed);
    let mut dag = new_share_dag(&schedule, epoch, epoch_seed);
    let settled = Amount::from_bits(fees as u64);
    apply_epoch_seal(
        &mut schedule,
        EpochId(1),
        settled,
        SEAL_TIME,
        &sealed,
        &mut epoch,
        &mut epoch_seed,
        &mut dag,
        &mut BTreeMap::new(),
        &mut fees,
        &mut pool,
        &mut l,
        &mut BTreeMap::new(),
        Some(&dir),
        &mut None,
        &mut Vec::new(),
        &mut Instant::now(),
        &mut false,
    )
    .unwrap();
    assert_eq!(fees, 0);
    let after_seal = books(&l, fees, &pool);
    let minted = (after_seal.supply - after_op.supply) as u64;
    assert_eq!(
        minted,
        EpochShareDag::phase1_epoch_emission(EpochId(0)).bits()
    );
    assert_eq!(
        after_seal.burned, after_op.burned,
        "the seal burns nothing more"
    );
    assert_eq!(after_seal.held, after_op.held + minted as u128);
    // The miner was paid the emission, its share of the fees and the pool's drip.
    let paid = l.pockets[&miner.address()].state.balance.bits();
    assert!(paid > minted);

    // From start to finish: supply before = supply after + burned - minted.
    assert_eq!(
        start.supply + minted as u128,
        after_seal.supply + (after_seal.burned - start.burned)
    );
    let _ = fs::remove_dir_all(dir);
}

/// Every fee a handler charges is counted through `add_unsettled_fee`, which counts its
/// unburned part: no handler adds to the unsettled fees by hand, where it could count the
/// worker's share alone and lose the pool's.
#[test]
fn every_handler_counts_its_fee_through_one_function() {
    fn scan(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = fs::read_to_string(&path).unwrap();
                for (n, line) in text.lines().enumerate() {
                    let adds = line.contains("saturating_add") || line.contains("+=");
                    if adds && line.contains("unsettled_fee") && !line.contains("split.unburned()")
                    {
                        found.push(format!("{}:{}", path.display(), n + 1));
                    }
                }
            }
        }
    }
    let mut found = Vec::new();
    scan(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(found.is_empty(), "fees counted by hand: {found:?}");
}
