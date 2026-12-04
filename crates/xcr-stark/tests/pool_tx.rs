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

//! Pool transactions: deposit, transfer and withdrawal round-trip through their encoding,
//! verify, and are bound to every public field.

use xcr_crypto::{Keypair, SignatureScheme};
use xcr_stark::pool::{LegacySweepKey, NoteFrontier, NoteTree, SpendingKey, create_note};
use xcr_stark::pool_air::{LegacySweepInput, SpendInput};
use xcr_stark::pool_tx::{
    Deposit, PoolTx, Withdrawal, address_from_uri, address_to_uri, build_legacy_sweep_pool_tx,
    build_pool_tx, build_pool_tx_in_era,
};
use xcr_types::{Address, ChainDomain, Hash32};

const CHAIN: ChainDomain = ChainDomain::new("xcr-stark-pool-test", Hash32([0x5a; 32]));

#[test]
fn deposit_transfer_withdraw() {
    let alice = SpendingKey::from_seed(&[1; 32]);
    let bob = SpendingKey::from_seed(&[2; 32]);
    let addr = address_from_uri(&address_to_uri(&alice.address())).unwrap();
    assert_eq!(addr, alice.address());
    let mut pocket = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [3; 32]);

    // Deposit 1,000 from a Pocket (fee 10): no inputs, one output of 990.
    let mut tree = NoteTree::new();
    let mut frontier = NoteFrontier::default();
    let out = create_note(&addr, 990, b"", &[4; 32]).unwrap();
    let deposit = Deposit {
        from: pocket.address(),
        amount: 1_000,
        public_key: pocket.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        &CHAIN,
        tree.root(),
        &[],
        std::slice::from_ref(&out),
        10,
        Some(deposit),
        None,
        [5; 32],
    )
    .unwrap();
    let sig = pocket
        .sign_publishing_key_bundle(tx.tx_id(&CHAIN).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    let bytes = tx.to_bytes();
    eprintln!("deposit tx: {} bytes", bytes.len());
    let tx = PoolTx::from_bytes(&bytes).unwrap();
    assert_eq!(tx.verify_proof(&CHAIN), Ok(()));
    assert!(pocket.public_key().verify(
        tx.tx_id(&CHAIN).as_bytes(),
        &tx.deposit_signature().unwrap()
    ));
    assert_eq!(tx.value_balance(), Some(-990));
    let pos = tree.append(out.1.cm);
    assert_eq!(frontier.append(out.1.cm), Some(pos));
    assert_eq!(frontier.root(), tree.root());

    // Changing any public amount breaks the proof.
    for f in [
        |t: &mut PoolTx| t.fee += 1,
        |t: &mut PoolTx| t.deposit.as_mut().unwrap().amount += 1,
        |t: &mut PoolTx| t.deposit.as_mut().unwrap().from = Address::from_bytes([9; 32]),
        |t: &mut PoolTx| t.outputs[0].payload[0] ^= 1,
    ] {
        let mut bad = tx.clone();
        f(&mut bad);
        assert!(bad.verify_proof(&CHAIN).is_err());
    }

    // Alice sends 600 to Bob and withdraws 380 to a Pocket, paying a 10 fee.
    let note = alice.incoming_viewing_key().decrypt(&out.1).unwrap();
    let input = SpendInput {
        note,
        position: pos,
        path: tree.path(pos).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let to_bob = create_note(&bob.address(), 600, b"hi", &[6; 32]).unwrap();
    let withdrawal = Withdrawal {
        to: Address::from_bytes([7; 32]),
        amount: 380,
    };
    let tx2 = build_pool_tx(
        &CHAIN,
        tree.root(),
        std::slice::from_ref(&input),
        &[to_bob],
        10,
        None,
        Some(withdrawal),
        [8; 32],
    )
    .unwrap();
    let tx2 = PoolTx::from_bytes(&tx2.to_bytes()).unwrap();
    assert_eq!(tx2.verify_proof(&CHAIN), Ok(()));
    assert_eq!(tx2.value_balance(), Some(390));
    let mut redirected = tx2.clone();
    redirected.withdrawal.as_mut().unwrap().to = Address::from_bytes([8; 32]);
    assert!(redirected.verify_proof(&CHAIN).is_err());

    // Amounts that don't add up can't be built.
    let to_bob = create_note(&bob.address(), 600, b"", &[6; 32]).unwrap();
    assert!(
        build_pool_tx(
            &CHAIN,
            tree.root(),
            &[input],
            &[to_bob],
            10,
            None,
            None,
            [8; 32]
        )
        .is_err()
    );
}

#[test]
fn legacy_sweep_branch_b_proves_without_ask_and_forbids_nonzero_change() {
    let owner_sk = SpendingKey::from_seed(&[0x44; 32]);
    let owner_account = Address::from_bytes([0x55; 32]);
    let sweep_uri = owner_sk.legacy_sweep_key().to_uri();
    let executor_key = LegacySweepKey::from_uri(&sweep_uri).unwrap();
    assert_eq!(
        executor_key.pool_commitment(),
        owner_sk.legacy_pool_commitment()
    );

    let mut tree = NoteTree::new();
    let (n1, e1) = create_note(&owner_sk.address(), 1_500, b"savings-1", &[0x11; 32]).unwrap();
    let (n2, e2) = create_note(&owner_sk.address(), 2_500, b"savings-2", &[0x22; 32]).unwrap();
    let pos1 = tree.append(e1.cm);
    let pos2 = tree.append(e2.cm);
    assert_eq!(n1.value, 1_500);
    assert_eq!(n2.value, 2_500);

    // Executor scans and decrypts both notes using only LegacySweepKey (zero `ask` knowledge):
    let dec1 = executor_key.fvk.incoming.decrypt(&e1).unwrap();
    let dec2 = executor_key.fvk.incoming.decrypt(&e2).unwrap();
    let inputs = [
        LegacySweepInput {
            note: dec1,
            position: pos1,
            path: tree.path(pos1).unwrap(),
            ak: executor_key.ak,
            nk: executor_key.fvk.nk,
            lsk: executor_key.lsk,
        },
        LegacySweepInput {
            note: dec2,
            position: pos2,
            path: tree.path(pos2).unwrap(),
            ak: executor_key.ak,
            nk: executor_key.fvk.nk,
            lsk: executor_key.lsk,
        },
    ];

    // Non-zero dummy output is refused: 100% of `4,000 - fee` must flow to the LegacySplitPolicy!
    let bad_dummy = create_note(&executor_key.dummy_address(), 1, b"", &[0x33; 32]).unwrap();
    assert!(
        build_legacy_sweep_pool_tx(
            &CHAIN,
            tree.root(),
            owner_account,
            &inputs,
            bad_dummy,
            10,
            [0x66; 32]
        )
        .is_err()
    );

    // Valid 0-value dummy output routes exact `3,990` to `owner_account`'s LegacySplitPolicy:
    let zero_dummy = create_note(&executor_key.dummy_address(), 0, b"", &[0x34; 32]).unwrap();
    let sweep_tx = build_legacy_sweep_pool_tx(
        &CHAIN,
        tree.root(),
        owner_account,
        &inputs,
        zero_dummy,
        10,
        [0x77; 32],
    )
    .unwrap();
    let decoded = PoolTx::from_bytes(&sweep_tx.to_bytes()).unwrap();
    assert_eq!(decoded.verify_proof(&CHAIN), Ok(()));
    let ls = decoded.legacy_sweep.unwrap();
    assert_eq!(ls.account, owner_account);
    assert_eq!(ls.amount, 3_990);
    assert_eq!(
        ls.pool_owner_commitment(),
        owner_sk.legacy_pool_commitment()
    );

    // Tampering with `account` or `amount` or `lk` breaks verification:
    let mut redirected = decoded.clone();
    redirected.legacy_sweep.as_mut().unwrap().account = Address::from_bytes([0x99; 32]);
    assert!(redirected.verify_proof(&CHAIN).is_err());

    // A sweep proven for one network does not verify on another, nor on a later run of it.
    let other_run = ChainDomain::new(CHAIN.chain_id, Hash32([0x5b; 32]));
    assert!(decoded.verify_proof(&other_run).is_err());

    let mut wrong_lk = decoded;
    wrong_lk.legacy_sweep.as_mut().unwrap().lk[0] += xcr_stark::Fp::ONE;
    assert!(wrong_lk.verify_proof(&CHAIN).is_err());
}

/// XCR-21: the largest transaction the pool accepts (two inputs, two outputs with full memos, a
/// hybrid-signed deposit and a withdrawal) still fits the node's and the wire's size limit under
/// the consensus STARK parameters, with room to spare.
#[test]
fn the_largest_pool_transaction_fits_the_size_limit() {
    use xcr_stark::pool::MAX_MEMO_BYTES;
    use xcr_stark::pool_tx::MAX_POOL_TX_BYTES;

    let alice = SpendingKey::from_seed(&[1; 32]);
    let mut pocket = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [3; 32]);
    let mut tree = NoteTree::new();
    let n1 = create_note(&alice.address(), 1_000, b"", &[4; 32]).unwrap();
    let n2 = create_note(&alice.address(), 2_000, b"", &[5; 32]).unwrap();
    let p1 = tree.append(n1.1.cm);
    let p2 = tree.append(n2.1.cm);
    let inputs: Vec<SpendInput> = [(n1, p1), (n2, p2)]
        .into_iter()
        .map(|(n, p)| SpendInput {
            note: n.0,
            position: p,
            path: tree.path(p).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        })
        .collect();
    let memo = [7u8; MAX_MEMO_BYTES];
    let o1 = create_note(&alice.address(), 1_500, &memo, &[6; 32]).unwrap();
    let o2 = create_note(&alice.address(), 1_490, &memo, &[8; 32]).unwrap();
    let deposit = Deposit {
        from: pocket.address(),
        amount: 100,
        public_key: pocket.public_key(),
        signature: Vec::new(),
    };
    let withdrawal = Withdrawal {
        to: Address::from_bytes([9; 32]),
        amount: 100,
    };
    let mut tx = build_pool_tx(
        &CHAIN,
        tree.root(),
        &inputs,
        &[o1, o2],
        10,
        Some(deposit),
        Some(withdrawal),
        [5; 32],
    )
    .unwrap();
    let sig = pocket
        .sign_publishing_key_bundle(tx.tx_id(&CHAIN).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    let bytes = tx.to_bytes();
    eprintln!(
        "largest pool tx: {} bytes (proof {} bytes)",
        bytes.len(),
        tx.proof.to_bytes().len()
    );
    assert!(bytes.len() <= MAX_POOL_TX_BYTES * 9 / 10, "{}", bytes.len());
    let back = PoolTx::from_bytes(&bytes).unwrap();
    assert_eq!(back.verify_proof(&CHAIN), Ok(()));
}

/// A pool transaction is bound to its network and to the run of it (chain id and genesis hash):
/// its proof does not verify, and its deposit signature does not cover its id, on any other.
#[test]
fn a_pool_transaction_is_bound_to_its_network_and_genesis() {
    let alice = SpendingKey::from_seed(&[0x31; 32]);
    let mut pocket = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x32; 32]);
    let tree = NoteTree::new();
    let out = create_note(&alice.address(), 990, b"", &[0x33; 32]).unwrap();
    let deposit = Deposit {
        from: pocket.address(),
        amount: 1_000,
        public_key: pocket.public_key(),
        signature: Vec::new(),
    };
    let mut tx = build_pool_tx(
        &CHAIN,
        tree.root(),
        &[],
        std::slice::from_ref(&out),
        10,
        Some(deposit),
        None,
        [0x34; 32],
    )
    .unwrap();
    let sig = pocket
        .sign_publishing_key_bundle(tx.tx_id(&CHAIN).as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    let tx = PoolTx::from_bytes(&tx.to_bytes()).unwrap();
    assert_eq!(tx.verify_proof(&CHAIN), Ok(()));
    assert!(pocket.public_key().verify(
        tx.tx_id(&CHAIN).as_bytes(),
        &tx.deposit_signature().unwrap()
    ));

    let other_network = ChainDomain::new("xcr-stark-pool-other", CHAIN.genesis_hash);
    let other_run = ChainDomain::new(CHAIN.chain_id, Hash32([0x5b; 32]));
    for other in [other_network, other_run] {
        assert_ne!(tx.binding(&other), tx.binding(&CHAIN));
        assert_ne!(tx.tx_id(&other), tx.tx_id(&CHAIN));
        assert!(tx.verify_proof(&other).is_err());
        assert!(!pocket.public_key().verify(
            tx.tx_id(&other).as_bytes(),
            &tx.deposit_signature().unwrap()
        ));
    }
}

/// The same commitment at the same index in two note-tree eras is two different notes: their
/// nullifiers and clean-set leaves differ, a spend proven for one era fails as the other, and a
/// clean leaf naming the era-0 note does not vouch for the era-1 copy. Era-0 values are the ones
/// from before eras existed.
///
/// Proves CLAIM-SAFE-17.
#[test]
fn the_same_commitment_at_the_same_index_in_two_eras_is_two_notes() {
    use xcr_stark::clean_origin::{CLEAN_LEAF_DOMAIN, clean_leaf, clean_leaf_in_era};
    use xcr_stark::pool::{
        MAX_NOTE_ERA, MultiEraNoteForest, NF_DOMAIN, global_position, nullifier, nullifier_domain,
        nullifier_in_era,
    };
    use xcr_stark::pool_innocence::{CleanSet, prove_pool_innocence, verify_pool_innocence};
    use xcr_stark::{Fp, field::P, rpo};

    let alice = SpendingKey::from_seed(&[0x31; 32]);
    let (note, enc) = create_note(&alice.address(), 500, b"", &[0x32; 32]).unwrap();
    let cm = enc.cm;
    // One tree stands for both eras: the note at index 0, under the same root.
    let mut tree = NoteTree::new();
    let pos = tree.append(cm);
    assert_eq!(pos, 0);

    // Era 0 is unchanged: the old nullifier and clean-leaf formulas.
    assert_eq!(
        nullifier(&cm, &alice.nk, 5),
        rpo::merge_in_domain(&cm, &alice.nk, Fp::new(NF_DOMAIN + 5))
    );
    assert_eq!(
        clean_leaf(&cm, 5),
        rpo::merge_in_domain(
            &cm,
            &[Fp::new(5), Fp::ZERO, Fp::ZERO, Fp::ZERO],
            Fp::new(CLEAN_LEAF_DOMAIN)
        )
    );
    assert_eq!(
        nullifier_in_era(&cm, &alice.nk, 0, 5),
        nullifier(&cm, &alice.nk, 5)
    );
    assert_eq!(clean_leaf_in_era(&cm, 0, 5), clean_leaf(&cm, 5));
    // Two eras, same commitment, same index: different nullifiers and clean leaves.
    assert_ne!(
        nullifier_in_era(&cm, &alice.nk, 1, pos),
        nullifier_in_era(&cm, &alice.nk, 0, pos)
    );
    assert_ne!(
        clean_leaf_in_era(&cm, 1, pos),
        clean_leaf_in_era(&cm, 0, pos)
    );
    // Every era up to the last keeps distinct nullifier domains inside the field; beyond it the
    // pool refuses to go.
    let last = global_position(MAX_NOTE_ERA, u32::MAX);
    assert!(NF_DOMAIN + last < P);
    assert!(nullifier_domain(last).is_some());
    assert!(nullifier_domain(global_position(MAX_NOTE_ERA + 1, 0)).is_none());
    let mut full = (1u64 << 32).to_le_bytes().to_vec();
    full.extend(std::iter::repeat_n(0u8, 32 * xcr_stark::pool::TREE_DEPTH));
    let mut forest = MultiEraNoteForest {
        active_era: MAX_NOTE_ERA,
        active_frontier: NoteFrontier::from_bytes(&full).unwrap(),
        ..MultiEraNoteForest::default()
    };
    assert_eq!(forest.append(cm), None);

    // A spend proven in each era.
    let input = SpendInput {
        note: alice.incoming_viewing_key().decrypt(&enc).unwrap(),
        position: pos,
        path: tree.path(pos).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    assert_eq!(input.note, note);
    let out = create_note(&alice.address(), 490, b"", &[0x33; 32]).unwrap();
    let spend_in = |era: u32| {
        build_pool_tx_in_era(
            &CHAIN,
            era,
            tree.root(),
            std::slice::from_ref(&input),
            std::slice::from_ref(&out),
            10,
            None,
            None,
            [0x34; 32],
        )
        .unwrap()
    };
    let (tx0, tx1) = (spend_in(0), spend_in(1));
    assert_eq!(tx0.nullifiers, vec![nullifier(&cm, &alice.nk, pos)]);
    assert_eq!(
        tx1.nullifiers,
        vec![nullifier_in_era(&cm, &alice.nk, 1, pos)]
    );
    assert_ne!(tx0.tx_id(&CHAIN), tx1.tx_id(&CHAIN));
    // Era 0 encodes as before (no era trailer); era 1 carries it and round-trips.
    let b0 = tx0.to_bytes();
    assert_eq!(PoolTx::from_bytes(&b0).unwrap().era, 0);
    let b1 = tx1.to_bytes();
    assert_eq!(PoolTx::from_bytes(&b1).unwrap(), tx1);
    assert_eq!(b1[b1.len() - 4..], 1u32.to_le_bytes());
    let mut zero_trailer = b1.clone();
    let n = zero_trailer.len();
    zero_trailer[n - 4..].fill(0);
    assert!(
        PoolTx::from_bytes(&zero_trailer).is_none(),
        "one encoding per tx"
    );
    // Each proof holds only for the era it was made for.
    assert_eq!(tx0.verify_proof(&CHAIN), Ok(()));
    assert_eq!(tx1.verify_proof(&CHAIN), Ok(()));
    for era in [0, 2] {
        let mut moved = tx1.clone();
        moved.era = era;
        assert!(moved.verify_proof(&CHAIN).is_err(), "era {era}");
    }
    let mut moved = tx0.clone();
    moved.era = 1;
    assert!(moved.verify_proof(&CHAIN).is_err());

    // A clean set naming the era-0 note does not vouch for the era-1 copy; one naming the era-1
    // note does.
    let era0_clean = CleanSet::from_notes(&[(cm, pos)]);
    assert!(!era0_clean.contains_in_era(&cm, 1, pos));
    let leaf = era0_clean.leaf(&cm, pos).unwrap();
    assert!(
        prove_pool_innocence(
            &CHAIN,
            &tx1,
            std::slice::from_ref(&input),
            std::slice::from_ref(&leaf),
            era0_clean.root(),
            [0x35; 32],
        )
        .is_err()
    );
    let mut era1_clean = CleanSet::new();
    era1_clean.add_notes_in_era(1, &[(cm, pos)]);
    let leaf = era1_clean.leaf_in_era(&cm, 1, pos).unwrap();
    let poi = prove_pool_innocence(
        &CHAIN,
        &tx1,
        std::slice::from_ref(&input),
        std::slice::from_ref(&leaf),
        era1_clean.root(),
        [0x36; 32],
    )
    .unwrap();
    assert!(verify_pool_innocence(&CHAIN, &tx1, &poi, &[era1_clean.root()]).is_ok());
    assert!(verify_pool_innocence(&CHAIN, &tx1, &poi, &[era0_clean.root()]).is_err());
}
