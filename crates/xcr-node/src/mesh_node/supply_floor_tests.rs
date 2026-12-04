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

//! The supply floor (`docs/LONG_TERM_SUSTAINABILITY.md` #16) on the node's real charging and
//! seal paths: under rules with a floor, nothing burns when a payment or an operation charges its
//! fee, and the seal that settles the fees burns `15%` of them while supply is at or above the
//! floor, or sends that `15%` to the Security Endurance Pool while it is below. Workers get `70%`
//! either way, and money is conserved to the bit.

use super::*;
use std::fs;
use xcr_types::FeeSplit;

const ALICE: [u8; 32] = [0xA7; 32];
const BOB: [u8; 32] = [0xB7; 32];
const SEAL_TIME: u64 = 1_800_000_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

/// A local schedule with Mainnet's supply floor from Epoch 0.
fn floor_rules() -> RuleSchedule {
    RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.supply_floor_bps = xcr_consensus::SUPPLY_FLOOR_BPS;
        })
        .unwrap()
}

/// A ledger that has issued 400 XCR and burned `burned` of it; Alice and Bob hold the rest.
fn world(name: &str, burned: u64) -> (PersistentLedger, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("xcr_supply_floor_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut l = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    l.append(WalRecord::RecordEpochSettlement {
        epoch: EpochId(0),
        minted_emission: xcr(400),
        worker_fees: Amount::ZERO,
        burned_fees: xcr(burned),
        payouts: Vec::new(),
    })
    .unwrap();
    let left = 400 - burned;
    for (seed, balance) in [(&ALICE, xcr(left / 3)), (&BOB, xcr(left - left / 3))] {
        let kp = xcr_contracts::keys::pocket_keypair(seed);
        l.append(WalRecord::UpsertPocket {
            address: kp.address(),
            public_key: kp.public_key(),
            state: PocketState::new(balance, xcr(50)),
        })
        .unwrap();
    }
    (l, dir)
}

/// Everything held (ledger, fees waiting for the seal, the pool), and the burned total.
fn held_and_burned(l: &PersistentLedger, fees: i64, pool: &SecurityEndurancePool) -> (u128, u64) {
    (
        l.total_live_accounted_bits() + fees as u128 + pool.balance.bits() as u128,
        l.total_burned.bits(),
    )
}

struct Settled {
    fees: Amount,
    burned_by_seal: u64,
    pool_deposit: u64,
    worker_fees: u64,
}

/// Charges an instant payment from Bob and a cancellable send from Alice under the floor rules,
/// as a node does, then applies the seal that settles their fees.
fn charge_and_seal(name: &str, burned_before: u64) -> Settled {
    let schedule = floor_rules();
    let rules = *schedule.rules_at(EpochId(0));
    let (mut l, dir) = world(name, burned_before);
    let mut fees = 0i64;
    let mut pool = SecurityEndurancePool::new();
    let start = held_and_burned(&l, fees, &pool);

    // An instant payment, applied as a node applies a certified one of Epoch 0.
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS * 3 + 7);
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
    let tx = Transaction {
        id: tx_signing_digest(&crate::test_chain(), &kind),
        kind,
        signature_bytes: Vec::new(),
    };
    let floor_bps = schedule.rules_at(EpochId(0)).supply_floor_bps;
    assert!(
        apply_finalized_tx_to_wal(
            &tx,
            EpochId(0),
            20_000,
            floor_bps,
            &mut l,
            &mut BTreeMap::new()
        )
        .unwrap()
    );
    crate::add_unsettled_fee(&mut fees, &crate::charge_split(floor_bps, tx.fee()));

    // A contract operation that charges a fee: a cancellable send from Alice.
    let s = xcr_contracts::cancellable_sends::sign_cancellable_send(
        &crate::test_chain(),
        &ALICE,
        &xcr_contracts::keys::pocket_keypair(&BOB).address(),
        xcr(5),
        SEAL_TIME + 600,
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS + 3),
        [9; 16],
    )
    .unwrap();
    let op_fee = s.fee;
    let create = NodeRpcRequest::CreateCancellableSend {
        send_id: s.send_id,
        sender: s.sender,
        sender_pubkey: s.sender_pubkey,
        recipient: s.recipient,
        amount: s.amount,
        cancel_until_unix: s.cancel_until_unix,
        fee: s.fee,
        salt: s.salt,
        sig: s.sig,
    };
    let (_, mutated, _) = run_contract_request(
        &crate::test_chain(),
        &create,
        &mut l,
        &mut BTreeMap::new(),
        None,
        &mut fees,
        &mut BTreeMap::new(),
        EpochId(0),
        &rules,
        NetworkProfile::LocalDevnet,
        None,
        SEAL_TIME,
    )
    .unwrap();
    assert!(mutated);

    // Nothing burned when the fees were charged: both wait whole for the seal.
    let charged = held_and_burned(&l, fees, &pool);
    assert_eq!(charged, start, "a charge burns nothing and moves every bit");
    assert_eq!(fees as u64, fee.bits() + op_fee.bits());

    // The seal of Epoch 0 settles them.
    let seed = Hash32::from_bytes([0x7b; 32]);
    let r0 = schedule.rules_at(EpochId(0));
    let miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    let share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &seed,
        miner.address(),
        None,
        vec![],
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let sealed = [(share, miner.public_key(), miner.public_key())];
    let (mut epoch, mut epoch_seed) = (EpochId(0), seed);
    let mut dag = new_share_dag(&schedule, epoch, epoch_seed);
    let settled = Amount::from_bits(fees as u64);
    apply_epoch_seal(
        &schedule,
        EpochId(0),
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
    let minted = EpochShareDag::phase1_epoch_emission(EpochId(0)).bits();
    let (held, burned) = held_and_burned(&l, fees, &pool);
    let burned_by_seal = burned - charged.1;
    // Conservation: what is held grows by the emission less what the seal burned.
    assert_eq!(held + burned_by_seal as u128, charged.0 + minted as u128);
    let paid = l.pockets[&miner.address()].state.balance.bits();
    let _ = fs::remove_dir_all(dir);
    Settled {
        fees: settled,
        burned_by_seal,
        pool_deposit: pool.balance.bits(),
        worker_fees: paid - minted,
    }
}

/// Safeguard 16 on the node: with Mainnet's supply floor (half of everything issued), fees burn
/// nothing when charged; the seal burns their `15%` while supply is above the floor and sends it
/// to the Security Endurance Pool while supply is below it, paying workers `70%` either way.
#[test]
fn the_seal_burns_fees_above_the_supply_floor_and_pools_the_burn_below_it() {
    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    assert_eq!(mainnet.rules_at(EpochId(0)).supply_floor_bps, 5_000);

    // 300 of 400 XCR issued still circulates: above the floor, the burn is taken.
    let above = charge_and_seal("above", 100);
    let split = FeeSplit::compute(above.fees);
    assert_eq!(above.burned_by_seal, split.burned.bits());
    assert!(above.burned_by_seal > 0);
    assert_eq!(above.pool_deposit, split.endurance_deposit.bits());
    assert_eq!(above.worker_fees, split.worker_reward.bits());

    // 150 of 400 XCR: below the floor, nothing burns and the pool takes the burn share.
    let below = charge_and_seal("below", 250);
    assert_eq!(below.fees, above.fees);
    assert_eq!(below.burned_by_seal, 0);
    assert_eq!(
        below.pool_deposit,
        split.endurance_deposit.bits() + split.burned.bits()
    );
    assert_eq!(below.worker_fees, split.worker_reward.bits());
}
