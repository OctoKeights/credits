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

//! Soundness of the shielded pool's proofs as seen from the wire: every public field of a pool
//! transaction is bound into the proof's Fiat-Shamir transcript, no field element is accepted
//! unless it is canonical (below `p`), and the decoders and the verifier never panic on
//! arbitrary bytes.

use xcr_stark::field::P;
use xcr_stark::pool::{NoteTree, SpendingKey, create_note, digest_from_bytes};
use xcr_stark::pool_air::{LegacySweepInput, SpendInput};
use xcr_stark::pool_tx::{
    PoolTx, Withdrawal, build_legacy_sweep_pool_tx, build_pool_tx, note_from_bytes,
};
use xcr_stark::{FieldElement, Fp, Fp3, StarkProof};
use xcr_types::{Address, ChainDomain, Hash32};

const CHAIN: ChainDomain = ChainDomain::new("xcr-stark-pool-test", Hash32([0x5a; 32]));

/// A transfer with one input, two outputs and a withdrawal: every optional part a spend can
/// carry except a deposit (whose signature the node checks, not the proof).
fn transfer() -> PoolTx {
    let alice = SpendingKey::from_seed(&[0x61; 32]);
    let bob = SpendingKey::from_seed(&[0x62; 32]);
    let mut tree = NoteTree::new();
    let (note, enc) = create_note(&alice.address(), 1_000, b"", &[1; 32]).unwrap();
    let pos = tree.append(enc.cm);
    let input = SpendInput {
        note,
        position: pos,
        path: tree.path(pos).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let to_bob = create_note(&bob.address(), 600, b"rent", &[2; 32]).unwrap();
    let change = create_note(&alice.address(), 300, b"", &[3; 32]).unwrap();
    let withdrawal = Withdrawal {
        to: Address::from_bytes([7; 32]),
        amount: 90,
    };
    let tx = build_pool_tx(
        &CHAIN,
        tree.root(),
        &[input],
        &[to_bob, change],
        10,
        None,
        Some(withdrawal),
        [4; 32],
    )
    .unwrap();
    let tx = PoolTx::from_bytes(&tx.to_bytes()).unwrap();
    assert_eq!(tx.verify_proof(&CHAIN), Ok(()));
    tx
}

/// Where each part of an encoded proof starts, from the decoded proof's shape.
fn trace_values_offset(p: &StarkProof) -> usize {
    let ood = p.ood_trace.len() + p.ood_trace_next.len() + p.ood_composition.len();
    64 + 3 * 4
        + ood * Fp3::BYTES
        + 4
        + 32 * p.fri_roots.len()
        + 4
        + p.fri_remainder.len() * Fp3::BYTES
        + 8
        + 4
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Changing any public field of a transaction, one at a time, makes its proof fail: the
/// statement's root, nullifiers and commitments directly, and everything else (fee, ciphertexts,
/// withdrawal recipient and amount, the presence of a deposit) through the binding hash.
#[test]
fn every_public_field_of_a_pool_transaction_is_bound_to_its_proof() {
    let tx = transfer();
    let mut mutations: Vec<(String, PoolTx)> = Vec::new();
    let mut add = |name: String, f: &dyn Fn(&mut PoolTx)| {
        let mut t = tx.clone();
        f(&mut t);
        assert_ne!(t, tx, "{name}: the mutation must change something");
        mutations.push((name, t));
    };
    for limb in 0..4 {
        add(format!("root[{limb}]"), &|t| t.root[limb] += Fp::ONE);
        add(format!("nullifier[{limb}]"), &|t| {
            t.nullifiers[0][limb] += Fp::ONE
        });
        for o in 0..2 {
            add(format!("output {o} cm[{limb}]"), &|t| {
                t.outputs[o].cm[limb] += Fp::ONE
            });
        }
    }
    for o in 0..2 {
        add(format!("output {o} kem first"), &|t| {
            t.outputs[o].kem_ciphertext[0] ^= 1
        });
        add(format!("output {o} kem last"), &|t| {
            *t.outputs[o].kem_ciphertext.last_mut().unwrap() ^= 0x80
        });
        add(format!("output {o} payload"), &|t| {
            *t.outputs[o].payload.last_mut().unwrap() ^= 1
        });
        add(format!("output {o} mac"), &|t| t.outputs[o].mac[31] ^= 1);
    }
    add("outputs swapped".into(), &|t| t.outputs.swap(0, 1));
    add("fee".into(), &|t| t.fee += 1);
    add("fee moved to withdrawal".into(), &|t| {
        t.fee -= 1;
        t.withdrawal.as_mut().unwrap().amount += 1;
    });
    add("withdrawal recipient".into(), &|t| {
        t.withdrawal.as_mut().unwrap().to = Address::from_bytes([8; 32])
    });
    add("withdrawal amount".into(), &|t| {
        t.withdrawal.as_mut().unwrap().amount -= 1
    });
    add("withdrawal dropped, fee raised".into(), &|t| {
        t.fee += t.withdrawal.take().unwrap().amount
    });
    for (name, bad) in &mutations {
        assert!(bad.verify_proof(&CHAIN).is_err(), "{name} is not bound");
    }
    assert_eq!(mutations.len(), 30);
}

/// The same for an estate sweep, whose statement also carries the owner and the sweep key
/// commitment, and whose binding names the account the value goes to.
#[test]
fn every_public_field_of_a_legacy_sweep_is_bound_to_its_proof() {
    let owner = SpendingKey::from_seed(&[0x71; 32]);
    let key = owner.legacy_sweep_key();
    let mut tree = NoteTree::new();
    let (_, enc) = create_note(&owner.address(), 2_000, b"", &[0x12; 32]).unwrap();
    let pos = tree.append(enc.cm);
    let input = LegacySweepInput {
        note: key.fvk.incoming.decrypt(&enc).unwrap(),
        position: pos,
        path: tree.path(pos).unwrap(),
        ak: key.ak,
        nk: key.fvk.nk,
        lsk: key.lsk,
    };
    let dummy = create_note(&key.dummy_address(), 0, b"", &[0x13; 32]).unwrap();
    let tx = build_legacy_sweep_pool_tx(
        &CHAIN,
        tree.root(),
        Address::from_bytes([0x55; 32]),
        &[input],
        dummy,
        10,
        [0x14; 32],
    )
    .unwrap();
    let tx = PoolTx::from_bytes(&tx.to_bytes()).unwrap();
    assert_eq!(tx.verify_proof(&CHAIN), Ok(()));

    let mut mutations: Vec<(String, PoolTx)> = Vec::new();
    let mut add = |name: String, f: &dyn Fn(&mut PoolTx)| {
        let mut t = tx.clone();
        f(&mut t);
        assert_ne!(t, tx, "{name}: the mutation must change something");
        mutations.push((name, t));
    };
    for limb in 0..4 {
        add(format!("root[{limb}]"), &|t| t.root[limb] += Fp::ONE);
        add(format!("nullifier[{limb}]"), &|t| {
            t.nullifiers[0][limb] += Fp::ONE
        });
        add(format!("cm[{limb}]"), &|t| t.outputs[0].cm[limb] += Fp::ONE);
        add(format!("owner[{limb}]"), &|t| {
            t.legacy_sweep.as_mut().unwrap().owner[limb] += Fp::ONE
        });
        add(format!("lk[{limb}]"), &|t| {
            t.legacy_sweep.as_mut().unwrap().lk[limb] += Fp::ONE
        });
    }
    add("account".into(), &|t| {
        t.legacy_sweep.as_mut().unwrap().account = Address::from_bytes([0x56; 32])
    });
    add("amount".into(), &|t| {
        t.legacy_sweep.as_mut().unwrap().amount -= 1
    });
    add("fee".into(), &|t| t.fee += 1);
    add("fee moved to amount".into(), &|t| {
        t.fee -= 1;
        t.legacy_sweep.as_mut().unwrap().amount += 1;
    });
    add("dummy payload".into(), &|t| t.outputs[0].payload[0] ^= 1);
    for (name, bad) in &mutations {
        assert!(bad.verify_proof(&CHAIN).is_err(), "{name} is not bound");
    }
    assert_eq!(mutations.len(), 25);
}

/// Flipping any bit of an encoded transaction outside its proof, and a sample of bits inside
/// it, either fails to decode or fails to verify; no flip panics.
#[test]
fn every_flipped_byte_of_an_encoded_pool_transaction_is_caught() {
    let tx = transfer();
    let bytes = tx.to_bytes();
    let proof_len = tx.proof.to_bytes().len();
    let header = bytes.len() - proof_len;
    let mut checked = 0;
    let positions = (0..header).chain((header..bytes.len()).step_by(proof_len / 150));
    for pos in positions {
        let mut bad = bytes.clone();
        bad[pos] ^= 1 << (pos % 8);
        if let Some(t) = PoolTx::from_bytes(&bad) {
            assert!(
                t.verify_proof(&CHAIN).is_err(),
                "byte {pos} of {} not bound",
                bytes.len()
            );
            checked += 1;
        }
    }
    assert!(
        checked > header / 2,
        "only {checked} tampered transactions decoded"
    );
}

/// No decoder reduces mod `p`: an encoding of `p` itself (an alias of 0) or of any value above
/// it is refused wherever a field element is read, in digests, notes, transactions, proofs and
/// extension-field elements alike, while `p - 1` is accepted.
#[test]
fn non_canonical_field_elements_are_refused_everywhere() {
    assert_eq!(Fp::from_canonical(P - 1).map(|f| f.value()), Some(P - 1));
    for bad in [P, P + 1, u64::MAX] {
        assert!(Fp::from_canonical(bad).is_none());
        assert!(<Fp as FieldElement>::read_bytes(&bad.to_le_bytes()).is_none());
        for c in 0..3 {
            let mut e = [0u8; 24];
            e[8 * c..8 * c + 8].copy_from_slice(&bad.to_le_bytes());
            assert!(
                <Fp3 as FieldElement>::read_bytes(&e).is_none(),
                "Fp3 limb {c}"
            );
        }
        for limb in 0..4 {
            let mut d = [0u8; 32];
            d[8 * limb..8 * limb + 8].copy_from_slice(&bad.to_le_bytes());
            assert!(digest_from_bytes(&d).is_none(), "digest limb {limb}");
        }
    }
    let mut max = [0u8; 32];
    for limb in 0..4 {
        max[8 * limb..8 * limb + 8].copy_from_slice(&(P - 1).to_le_bytes());
    }
    assert!(digest_from_bytes(&max).is_some());

    let tx = transfer();
    let bytes = tx.to_bytes();
    let set = |b: &mut [u8], at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());

    // The root (offset 0), the nullifier (after the root and its count) and the first output's
    // commitment (after the nullifier and the output count).
    for (what, at) in [("root", 0), ("nullifier", 33), ("output cm", 66)] {
        for limb in 0..4 {
            for v in [P, u64::MAX] {
                let mut b = bytes.clone();
                set(&mut b, at + 8 * limb, v);
                assert!(
                    PoolTx::from_bytes(&b).is_none(),
                    "{what} limb {limb} = {v:#x}"
                );
            }
        }
    }
    let note = xcr_stark::pool_tx::note_bytes(&tx.outputs[0]);
    assert!(note_from_bytes(&note).is_some());
    let mut b = note.clone();
    set(&mut b, 24, P);
    assert!(note_from_bytes(&b).is_none());

    // Inside the proof: an out-of-domain value (Fp3, each limb) and an opened trace value (Fp).
    let proof = tx.proof.to_bytes();
    assert!(StarkProof::from_bytes(&proof).is_some());
    for limb in 0..3 {
        let mut b = proof.clone();
        set(&mut b, 64 + 4 + 8 * limb, P);
        assert!(StarkProof::from_bytes(&b).is_none(), "ood limb {limb}");
    }
    let at = trace_values_offset(&tx.proof);
    assert_eq!(
        &proof[at..at + 8],
        &tx.proof.trace.values[0].value().to_le_bytes()
    );
    let mut b = proof.clone();
    set(&mut b, at, P);
    assert!(StarkProof::from_bytes(&b).is_none(), "trace value");
    let last = proof.len() - 32 * tx.proof.fri.last().unwrap().proof.len() - 4 - Fp3::BYTES;
    let mut b = proof;
    set(&mut b, last + 16, u64::MAX);
    assert!(StarkProof::from_bytes(&b).is_none(), "last FRI value");
}

/// Truncated, extended and random inputs never make a decoder or the verifier panic, and a
/// decoded proof of the wrong shape is refused rather than indexed out of bounds.
#[test]
fn decoders_and_verifier_never_panic_on_arbitrary_bytes() {
    let tx = transfer();
    let bytes = tx.to_bytes();
    for cut in (0..bytes.len()).step_by(7).chain([bytes.len() - 1]) {
        assert!(PoolTx::from_bytes(&bytes[..cut]).is_none(), "cut at {cut}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(PoolTx::from_bytes(&longer).is_none());
    let proof = tx.proof.to_bytes();
    for cut in (0..proof.len()).step_by(13) {
        assert!(
            StarkProof::from_bytes(&proof[..cut]).is_none(),
            "cut at {cut}"
        );
    }

    let mut state = 0x5eed_1234_abcd_0001u64;
    for _ in 0..20_000 {
        let len = (xorshift(&mut state) % 2_048) as usize;
        let junk: Vec<u8> = (0..len).map(|_| xorshift(&mut state) as u8).collect();
        let _ = PoolTx::from_bytes(&junk);
        let _ = StarkProof::from_bytes(&junk);
        let _ = note_from_bytes(&junk);
        let _ = digest_from_bytes(&junk);
    }
    // Counts that promise far more than the bytes hold.
    let mut huge = vec![0u8; 64];
    huge.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(StarkProof::from_bytes(&huge).is_none());

    // Proofs whose every part has one element too few or too many.
    type Reshape = fn(&mut StarkProof);
    let shapes: Vec<(&str, Reshape)> = vec![
        ("ood_trace -1", |p| {
            let _ = p.ood_trace.pop();
        }),
        ("ood_trace_next +1", |p| p.ood_trace_next.push(Fp3::ZERO)),
        ("ood_composition -1", |p| {
            let _ = p.ood_composition.pop();
        }),
        ("fri_roots -1", |p| {
            let _ = p.fri_roots.pop();
        }),
        ("fri_remainder +1", |p| p.fri_remainder.push(Fp3::ZERO)),
        ("trace values -1", |p| {
            let _ = p.trace.values.pop();
        }),
        ("trace proof +1", |p| p.trace.proof.push(Default::default())),
        ("composition values +1", |p| {
            p.composition.values.push(Fp3::ZERO)
        }),
        ("composition proof -1", |p| {
            let _ = p.composition.proof.pop();
        }),
        ("fri layers -1", |p| {
            let _ = p.fri.pop();
        }),
        ("fri layers +1", |p| p.fri.push(Default::default())),
        ("fri[0] values -1", |p| {
            let _ = p.fri[0].values.pop();
        }),
        ("last fri proof -1", |p| {
            let _ = p.fri.last_mut().unwrap().proof.pop();
        }),
        ("everything emptied", |p| {
            *p = StarkProof {
                trace_root: p.trace_root,
                composition_root: p.composition_root,
                ood_trace: Vec::new(),
                ood_trace_next: Vec::new(),
                ood_composition: Vec::new(),
                fri_roots: Vec::new(),
                fri_remainder: Vec::new(),
                pow_nonce: 0,
                trace: Default::default(),
                composition: Default::default(),
                fri: Vec::new(),
            }
        }),
    ];
    for (name, f) in shapes {
        let mut bad = tx.clone();
        f(&mut bad.proof);
        let round_tripped = StarkProof::from_bytes(&bad.proof.to_bytes()).unwrap();
        assert_eq!(round_tripped, bad.proof, "{name}");
        assert!(bad.verify_proof(&CHAIN).is_err(), "{name}");
    }

    // Random multi-byte damage to the proof that still decodes must still fail cleanly.
    let mut decoded = 0;
    for _ in 0..200 {
        let mut b = proof.clone();
        for _ in 0..1 + xorshift(&mut state) % 8 {
            let at = (xorshift(&mut state) as usize) % b.len();
            b[at] = xorshift(&mut state) as u8;
        }
        if b == proof {
            continue;
        }
        if let Some(p) = StarkProof::from_bytes(&b) {
            let mut t = tx.clone();
            t.proof = p;
            assert!(t.verify_proof(&CHAIN).is_err());
            decoded += 1;
        }
    }
    assert!(decoded > 0);
}

/// E18: an estate sweep at the very top of its range, two notes of the largest value, proves and
/// verifies with `value_balance = 2 * MAX_NOTE_VALUE`; a claim one bit above it (or a fee moved
/// into the swept amount) is refused, whatever the proof.
#[test]
fn a_legacy_sweep_at_its_value_limit_verifies_and_one_bit_more_does_not() {
    use xcr_stark::pool::MAX_NOTE_VALUE;
    use xcr_stark::pool_air::{LegacySweepAir, LegacySweepStatement};

    let owner = SpendingKey::from_seed(&[0x81; 32]);
    let key = owner.legacy_sweep_key();
    let mut tree = NoteTree::new();
    let inputs: Vec<LegacySweepInput> = [0x82u8, 0x83]
        .iter()
        .map(|&s| {
            let (_, enc) = create_note(&owner.address(), MAX_NOTE_VALUE, b"", &[s; 32]).unwrap();
            let pos = tree.append(enc.cm);
            (enc, pos)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|(enc, pos)| LegacySweepInput {
            note: key.fvk.incoming.decrypt(&enc).unwrap(),
            position: pos,
            path: tree.path(pos).unwrap(),
            ak: key.ak,
            nk: key.fvk.nk,
            lsk: key.lsk,
        })
        .collect();
    let dummy = create_note(&key.dummy_address(), 0, b"", &[0x84; 32]).unwrap();
    let tx = build_legacy_sweep_pool_tx(
        &CHAIN,
        tree.root(),
        Address::from_bytes([0x85; 32]),
        &inputs,
        dummy,
        10,
        [0x86; 32],
    )
    .unwrap();
    assert_eq!(tx.value_balance(), Some(2 * MAX_NOTE_VALUE as i64));
    assert_eq!(tx.verify_proof(&CHAIN), Ok(()));

    // One bit more swept than the two notes hold.
    let mut over = tx.clone();
    over.legacy_sweep.as_mut().unwrap().amount += 1;
    assert_eq!(over.value_balance(), Some(2 * MAX_NOTE_VALUE as i64 + 1));
    assert!(over.verify_proof(&CHAIN).is_err());
    let st = over.legacy_statement(&CHAIN).unwrap();
    assert!(LegacySweepAir::new(st).is_none());

    // The same total, with a bit of the fee moved into the sweep: bound by the binding.
    let mut moved = tx.clone();
    moved.legacy_sweep.as_mut().unwrap().amount += 1;
    moved.fee -= 1;
    assert_eq!(moved.value_balance(), tx.value_balance());
    assert!(moved.verify_proof(&CHAIN).is_err());

    // A statement claiming a zero or negative sweep is not a statement at all.
    for bad in [0, -1] {
        let st = LegacySweepStatement {
            value_balance: bad,
            ..tx.legacy_statement(&CHAIN).unwrap()
        };
        assert!(LegacySweepAir::new(st).is_none());
    }
}

/// E18: two transactions spending the same note carry the same nullifier, so the second is a
/// double spend whatever else differs; within one transaction the circuit refuses a repeated
/// nullifier outright.
#[test]
fn the_same_note_gives_the_same_nullifier_in_every_transaction() {
    use xcr_stark::pool_air::{SpendAir, SpendStatement};

    let alice = SpendingKey::from_seed(&[0x91; 32]);
    let mut tree = NoteTree::new();
    let (_, enc) = create_note(&alice.address(), 500, b"", &[0x92; 32]).unwrap();
    let pos = tree.append(enc.cm);
    let input = SpendInput {
        note: alice.incoming_viewing_key().decrypt(&enc).unwrap(),
        position: pos,
        path: tree.path(pos).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let spend = |seed: u8, value: u64| {
        let out = create_note(&alice.address(), value, b"", &[seed; 32]).unwrap();
        build_pool_tx(
            &CHAIN,
            tree.root(),
            std::slice::from_ref(&input),
            &[out],
            500 - value,
            None,
            None,
            [seed; 32],
        )
        .unwrap()
    };
    let a = spend(0x93, 490);
    let b = spend(0x94, 480);
    assert_eq!(a.verify_proof(&CHAIN), Ok(()));
    assert_eq!(b.verify_proof(&CHAIN), Ok(()));
    assert_ne!(a.tx_id(&CHAIN), b.tx_id(&CHAIN));
    assert_eq!(a.nullifiers, b.nullifiers);

    // Both inputs of one transaction naming the same nullifier: no such statement.
    let st = a.statement(&CHAIN).unwrap();
    let doubled = SpendStatement {
        nullifiers: vec![st.nullifiers[0], st.nullifiers[0]],
        ..st
    };
    assert!(SpendAir::new(doubled).is_none());
}
