// SPDX-License-Identifier: Apache-2.0

//! Fees conserve supply to the bit: every fee a payment or a contract operation charges leaves
//! its Pocket, and is burned in part at once and waits, unsettled, for the rest; the seal pays
//! that rest out to the workers and the Security Endurance Pool and burns nothing more. Supply
//! before is supply after plus what was burned, at every step.

use super::*;
use std::fs;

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
        apply_finalized_tx_to_wal(&tx, EpochId(0), 20_000, &mut l, &mut BTreeMap::new()).unwrap()
    );
    crate::add_unsettled_fee(&mut fees, &FeeSplit::compute(tx.fee()));
    let after_payment = books(&l, fees, &pool);
    assert_fee_step(start, after_payment, "payment");

    // A contract operation that charges a fee: Alice registers a handle.
    let (name, owner, owner_pk, handle_fee, tx_id, sig65) =
        sign_handle_register(&crate::test_chain(), &ALICE, "@alice.xcr", "xcrstealth2_t").unwrap();
    let register = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id,
        normalized_name: name,
        actor: owner,
        actor_pubkey: owner_pk,
        target_owner: owner,
        stealth_uri: "xcrstealth2_t".to_owned(),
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

    // The seal settles every unsettled fee: it mints the epoch's emission, burns nothing, and
    // what is held grows by exactly what it minted.
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let seed = Hash32::from_bytes([0x7a; 32]);
    let r0 = rules.rules_at(EpochId(0));
    let miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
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
    let mut dag = new_share_dag(&rules, epoch, epoch_seed);
    let settled = Amount::from_bits(fees as u64);
    apply_epoch_seal(
        &rules,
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
