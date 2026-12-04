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

//! The zero-knowledge Proof of Innocence for pool payments: it round-trips through its encoding,
//! verifies for the payment it was made for, and the bytes a recipient receives carry no Merkle
//! path, leaf or note commitment.

use xcr_stark::Fp;
use xcr_stark::clean_origin::clean_leaf;
use xcr_stark::pool::{NoteTree, SpendingKey, create_note, digest_bytes};
use xcr_stark::pool_air::SpendInput;
use xcr_stark::pool_innocence::CleanSet;
use xcr_stark::pool_innocence::{
    CleanLeaf, InnocenceError, PoolInnocence, prove_pool_innocence, verify_pool_innocence,
};
use xcr_stark::pool_tx::{PoolTx, build_pool_tx};
use xcr_types::{ChainDomain, Hash32};

const CHAIN: ChainDomain = ChainDomain::new("xcr-stark-poi-test", Hash32([0x6b; 32]));

/// Alice holds two notes in the pool, both in a published clean set among decoys, and pays Bob
/// with both.
struct Payment {
    tx: PoolTx,
    inputs: Vec<SpendInput>,
    clean: CleanSet,
    leaves: Vec<CleanLeaf>,
}

fn payment() -> Payment {
    let alice = SpendingKey::from_seed(&[0x71; 32]);
    let bob = SpendingKey::from_seed(&[0x72; 32]);
    let mut pool_tree = NoteTree::new();
    let mut clean_notes = Vec::new();
    let mut inputs = Vec::new();
    for (i, value) in [700u64, 500].into_iter().enumerate() {
        let (_, decoy) = create_note(&bob.address(), 9, b"", &[0x80 + i as u8; 32]).unwrap();
        clean_notes.push((decoy.cm, pool_tree.append(decoy.cm)));
        let (note, enc) = create_note(&alice.address(), value, b"", &[0x90 + i as u8; 32]).unwrap();
        let position = pool_tree.append(enc.cm);
        clean_notes.push((enc.cm, position));
        inputs.push(SpendInput {
            note,
            position,
            path: Vec::new(),
            ask: alice.ask,
            nk: alice.nk,
        });
    }
    for input in &mut inputs {
        input.path = pool_tree.path(input.position).unwrap();
    }
    let clean = CleanSet::from_notes(&clean_notes);
    let leaves = inputs
        .iter()
        .map(|i| clean.leaf(&i.note.commitment(), i.position).unwrap())
        .collect();
    let out = create_note(&bob.address(), 1_190, b"coffee", &[0xa0; 32]).unwrap();
    let tx = build_pool_tx(
        &CHAIN,
        pool_tree.root(),
        &inputs,
        &[out],
        10,
        None,
        None,
        [0xa1; 32],
    )
    .unwrap();
    Payment {
        tx,
        inputs,
        clean,
        leaves,
    }
}

/// Proves CLAIM-PRIV-02: what the recipient receives identifies no leaf. The encoded proof
/// verifies for its payment (allowed) and a proof against a set the recipient does not accept is
/// refused; and neither the spent notes' commitments, nor any Merkle sibling of the clean set or
/// of the pool tree, nor any field element of a commitment appears in the transmitted bytes.
#[test]
fn the_recipient_learns_no_leaf_path_or_commitment() {
    let p = payment();
    let root = p.clean.root();
    let poi = prove_pool_innocence(&CHAIN, &p.tx, &p.inputs, &p.leaves, root, [0xb0; 32]).unwrap();
    let bytes = poi.to_bytes();
    eprintln!("Proof of Innocence for 2 inputs: {} bytes", bytes.len());
    let received = PoolInnocence::from_bytes(&bytes).unwrap();
    assert_eq!(received, poi);
    assert_eq!(received.association_root(), Some(root));
    assert_eq!(
        verify_pool_innocence(&CHAIN, &p.tx, &received, &[root]),
        Ok(())
    );
    let mut other_root = root;
    other_root[0] += Fp::ONE;
    assert_eq!(
        verify_pool_innocence(&CHAIN, &p.tx, &received, &[other_root]),
        Err(InnocenceError::RootNotAccepted)
    );

    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    for (input, leaf) in p.inputs.iter().zip(&p.leaves) {
        let cm = input.note.commitment();
        assert!(!contains(&digest_bytes(&cm)), "leaf commitment leaked");
        let named = clean_leaf(&cm, input.position);
        assert!(!contains(&digest_bytes(&named)), "clean leaf leaked");
        for felt in cm {
            assert!(
                !contains(&felt.value().to_le_bytes()),
                "commitment element leaked"
            );
        }
        // Both trees hold four leaves, so the siblings at levels 0 and 1 are the real
        // neighbours that locate the leaf; higher ones are roots of empty subtrees, constants
        // of every tree that say nothing.
        for sib in leaf.siblings[..2].iter().chain(&input.path[..2]) {
            assert!(!contains(&digest_bytes(sib)), "Merkle path leaked");
        }
    }
}

/// A Proof of Innocence for a deposit (no shielded input) is refused: its source is public.
#[test]
fn a_payment_that_spends_no_note_has_no_proof_of_innocence() {
    let p = payment();
    let root = p.clean.root();
    let poi = prove_pool_innocence(&CHAIN, &p.tx, &p.inputs, &p.leaves, root, [0xb1; 32]).unwrap();
    let mut deposit_like = p.tx.clone();
    deposit_like.nullifiers.clear();
    assert_eq!(
        verify_pool_innocence(&CHAIN, &deposit_like, &poi, &[root]),
        Err(InnocenceError::NoShieldedInputs)
    );
    assert!(prove_pool_innocence(&CHAIN, &deposit_like, &[], &[], root, [0; 32]).is_err());
    // Truncated or padded encodings never decode.
    let bytes = poi.to_bytes();
    assert!(PoolInnocence::from_bytes(&bytes[..bytes.len() - 1]).is_none());
    let mut padded = bytes.clone();
    padded.push(0);
    assert!(PoolInnocence::from_bytes(&padded).is_none());
}
