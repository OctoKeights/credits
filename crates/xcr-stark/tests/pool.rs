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

//! End-to-end shielded pool: wallets send encrypted notes, spend them with a STARK, and audit
//! with viewing keys.

use xcr_stark::Fp;
use xcr_stark::pool::{
    FullViewingKey, IncomingViewingKey, Note, NoteTree, SpendingKey, create_note,
};
use xcr_stark::pool_air::{SpendInput, SpendStatement, prove_spend, verify_spend};

struct Wallet {
    key: SpendingKey,
    /// (note, position) pairs found by scanning.
    notes: Vec<(Note, u32)>,
}

fn spend_input(w: &Wallet, tree: &NoteTree, idx: usize) -> SpendInput {
    let (note, position) = w.notes[idx].clone();
    SpendInput {
        note,
        position,
        path: tree.path(position).unwrap(),
        ask: w.key.ask,
        nk: w.key.nk,
    }
}

#[test]
fn send_spend_and_audit() {
    let mut alice = Wallet {
        key: SpendingKey::from_seed(&[0x11; 32]),
        notes: Vec::new(),
    };
    let mut bob = Wallet {
        key: SpendingKey::from_seed(&[0x22; 32]),
        notes: Vec::new(),
    };
    let mut tree = NoteTree::new();
    let mut chain = Vec::new(); // every encrypted note ever published

    // Someone pays Alice twice (and an unrelated note lands in between).
    for (i, (to, value)) in [
        (alice.key.address(), 700u64),
        (bob.key.address(), 5),
        (alice.key.address(), 300),
    ]
    .into_iter()
    .enumerate()
    {
        let (_, enc) = create_note(&to, value, b"payment", &[i as u8 + 1; 32]).unwrap();
        tree.append(enc.cm);
        chain.push(enc);
    }

    // Alice finds her notes with her incoming viewing key alone.
    let scan =
        |ivk: &IncomingViewingKey, chain: &[xcr_stark::pool::EncryptedNote]| -> Vec<(Note, u32)> {
            chain
                .iter()
                .enumerate()
                .filter_map(|(pos, enc)| ivk.decrypt(enc).map(|n| (n, pos as u32)))
                .collect()
        };
    alice.notes = scan(&alice.key.incoming_viewing_key(), &chain);
    assert_eq!(
        alice.notes.iter().map(|(n, _)| n.value).collect::<Vec<_>>(),
        [700, 300]
    );

    // Alice pays Bob 850 from both notes, keeps 140 change, pays a 10 fee.
    let (to_bob, enc_bob) = create_note(&bob.key.address(), 850, b"rent", &[0x31; 32]).unwrap();
    let (change, enc_change) = create_note(&alice.key.address(), 140, b"", &[0x32; 32]).unwrap();
    let inputs = [spend_input(&alice, &tree, 0), spend_input(&alice, &tree, 1)];
    let binding = [0x5a; 32];
    let (statement, proof) = prove_spend(
        tree.root(),
        &inputs,
        &[to_bob.clone(), change.clone()],
        binding,
        [0x77; 32],
    )
    .unwrap();
    assert_eq!(statement.value_balance, 10);
    assert_eq!(statement.commitments, vec![enc_bob.cm, enc_change.cm]);
    assert_eq!(verify_spend(&statement, &proof), Ok(()));
    let bytes = proof.to_bytes();
    eprintln!("2-in 2-out spend proof: {} bytes", bytes.len());

    // The ledger appends the outputs; Bob finds and can later spend his.
    for enc in [enc_bob.clone(), enc_change.clone()] {
        tree.append(enc.cm);
        chain.push(enc);
    }
    bob.notes = scan(&bob.key.incoming_viewing_key(), &chain);
    assert_eq!(
        bob.notes.iter().map(|(n, _)| n.value).collect::<Vec<_>>(),
        [5, 850]
    );
    assert_eq!(bob.notes[1].0.memo, b"rent");

    // An auditor with Alice's exported full viewing key sees her incoming notes and
    // recognises both spends, but holds no spend secret.
    let fvk = FullViewingKey::from_bytes(&alice.key.full_viewing_key().to_bytes()).unwrap();
    let seen = scan(&fvk.incoming, &chain);
    assert_eq!(
        seen.iter().map(|(n, _)| n.value).collect::<Vec<_>>(),
        [700, 300, 140]
    );
    for ((note, pos), nf) in alice.notes.iter().zip(&statement.nullifiers) {
        assert!(fvk.is_own_spend(note, *pos, nf));
    }
    // Bob's viewing key sees nothing of Alice's spends.
    let bob_fvk = bob.key.full_viewing_key();
    assert!(!bob_fvk.is_own_spend(
        &alice.notes[0].0,
        alice.notes[0].1,
        &statement.nullifiers[0]
    ));

    // No secret appears in the proof: spend keys, nullifier keys or note randomness.
    let secrets: Vec<Fp> = alice
        .key
        .ask
        .iter()
        .chain(&alice.key.nk)
        .chain(alice.notes.iter().flat_map(|(n, _)| n.r.iter()))
        .chain(to_bob.r.iter())
        .copied()
        .collect();
    for s in secrets {
        let needle = s.value().to_le_bytes();
        assert!(
            !bytes.windows(8).any(|w| w == needle),
            "secret {s:?} in proof"
        );
    }

    // Bob spends his 850 to a 1-output withdrawal of 600 public value: 850 in, 250 out.
    let (out, _) = create_note(&alice.key.address(), 250, b"", &[0x41; 32]).unwrap();
    let (st2, proof2) = prove_spend(
        tree.root(),
        &[spend_input(&bob, &tree, 1)],
        &[out],
        [0x6b; 32],
        [0x78; 32],
    )
    .unwrap();
    assert_eq!(st2.value_balance, 600);
    assert_eq!(verify_spend(&st2, &proof2), Ok(()));
}

#[test]
fn every_public_field_is_bound_to_the_proof() {
    let alice = SpendingKey::from_seed(&[0x51; 32]);
    let mut tree = NoteTree::new();
    let (n, enc) = create_note(&alice.address(), 40, b"", &[1; 32]).unwrap();
    let position = tree.append(enc.cm);
    let input = SpendInput {
        note: n,
        position,
        path: tree.path(position).unwrap(),
        ask: alice.ask,
        nk: alice.nk,
    };
    let (out, _) = create_note(&alice.address(), 30, b"", &[2; 32]).unwrap();
    let (st, proof) = prove_spend(
        tree.root(),
        std::slice::from_ref(&input),
        std::slice::from_ref(&out),
        [9; 32],
        [3; 32],
    )
    .unwrap();
    assert_eq!(verify_spend(&st, &proof), Ok(()));

    let mut variants: Vec<SpendStatement> = Vec::new();
    let mut s = st.clone();
    s.root[0] += Fp::ONE;
    variants.push(s);
    let mut s = st.clone();
    s.nullifiers[0][2] += Fp::ONE;
    variants.push(s);
    let mut s = st.clone();
    s.commitments[0][1] += Fp::ONE;
    variants.push(s);
    let mut s = st.clone();
    s.value_balance += 1;
    variants.push(s);
    let mut s = st.clone();
    s.binding[31] ^= 1; // the proof can't be moved to another transaction
    variants.push(s);
    for v in &variants {
        assert!(verify_spend(v, &proof).is_err(), "{v:?}");
    }

    // The same note twice in one spend is refused outright.
    assert!(
        prove_spend(
            tree.root(),
            &[input.clone(), input],
            &[out],
            [9; 32],
            [3; 32]
        )
        .is_err()
    );

    // Another wallet's keys can't build a spend of Alice's note.
    let bob = SpendingKey::from_seed(&[0x52; 32]);
    let stolen = SpendInput {
        ask: bob.ask,
        nk: bob.nk,
        ..SpendInput {
            note: create_note(&alice.address(), 40, b"", &[1; 32]).unwrap().0,
            position,
            path: tree.path(position).unwrap(),
            ask: alice.ask,
            nk: alice.nk,
        }
    };
    let (o, _) = create_note(&bob.address(), 40, b"", &[4; 32]).unwrap();
    assert!(prove_spend(tree.root(), &[stolen], &[o], [9; 32], [3; 32]).is_err());
}
