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

//! The zero-knowledge Proof of Innocence against a cheating payer, through the node's real pool
//! handler (`docs/ZK_COMPLIANCE.md` §4). Alice holds a clean note A (in the published clean set)
//! and a dirty note B (not in it). She tries to make A vouch for a payment that spends B, to reuse
//! A's proof on a second payment, and to show the recipient one payment while settling another.

use xcr_crypto::{Keypair, SignatureScheme};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_stark::clean_origin::{CleanOriginWitness, prove_clean_origin};
use xcr_stark::pool::{NoteTree, SpendingKey, create_note, nullifier};
use xcr_stark::pool_air::SpendInput;
use xcr_stark::pool_innocence::{
    CleanLeaf, InnocenceError, PoolInnocence, prove_pool_innocence, verify_pool_innocence,
};
use xcr_stark::pool_tx::{Deposit, PoolTx, build_pool_tx, note_from_bytes};
use xcr_stark::rpo::Digest;
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::{Amount, ChainDomain, PocketState};

use crate::pq_pool::execute_pq_pool_rpc;

const FEE: u64 = 10;

struct World {
    _dir: std::path::PathBuf,
    chain: ChainDomain,
    ledger: PersistentLedger,
    fees: i64,
    pocket: Keypair,
    alice: SpendingKey,
    bob: SpendingKey,
    /// The pool's note tree, as the node holds it.
    tree: NoteTree,
}

impl World {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr_poi_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let pocket = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa1; 32]);
        ledger
            .append(WalRecord::UpsertPocket {
                address: pocket.address(),
                public_key: pocket.public_key(),
                state: PocketState::new(
                    Amount::from_credits(100).unwrap(),
                    Amount::from_credits(100).unwrap(),
                ),
            })
            .unwrap();
        Self {
            _dir: dir,
            chain: crate::test_chain(),
            ledger,
            fees: 0,
            pocket,
            alice: SpendingKey::from_seed(&[0xa2; 32]),
            bob: SpendingKey::from_seed(&[0xa3; 32]),
            tree: NoteTree::new(),
        }
    }

    /// Submits `tx` to the node's pool handler: `true` if the node accepted (or already holds) it.
    fn submit(&mut self, tx: &PoolTx) -> bool {
        let req = NodeRpcRequest::PqPoolTransact {
            tx_bytes: tx.to_bytes(),
        };
        match execute_pq_pool_rpc(
            &self.chain,
            &req,
            &mut self.ledger,
            &mut self.fees,
            &crate::test_genesis_rules(),
        )
        .unwrap()
        .unwrap()
        .0
        {
            NodeRpcResponse::ContractReceipt { accepted, .. } => accepted,
            other => panic!("unexpected response {other:?}"),
        }
    }

    /// Deposits `amount` from the Pocket into a note for Alice; returns its spend input.
    fn deposit(&mut self, amount: u64, seed: u8) -> SpendInput {
        let out = create_note(&self.alice.address(), amount - FEE, b"", &[seed; 32]).unwrap();
        let deposit = Deposit {
            from: self.pocket.address(),
            amount,
            public_key: self.pocket.public_key(),
            signature: Vec::new(),
        };
        let mut tx = build_pool_tx(
            &self.chain,
            self.tree.root(),
            &[],
            &[out],
            FEE,
            Some(deposit),
            None,
            [seed; 32],
        )
        .unwrap();
        let sig = self
            .pocket
            .sign_publishing_key_bundle(tx.tx_id(&self.chain).as_bytes())
            .unwrap();
        tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
        assert!(self.submit(&tx));
        let position = self.tree.append(tx.outputs[0].cm);
        let enc = note_from_bytes(&self.ledger.pq_pool_notes[position as usize]).unwrap();
        SpendInput {
            note: self.alice.incoming_viewing_key().decrypt(&enc).unwrap(),
            position,
            path: Vec::new(),
            ask: self.alice.ask,
            nk: self.alice.nk,
        }
    }

    /// A payment to Bob spending `input` (with a fresh path against the current tree).
    fn pay_bob(&self, input: &SpendInput, seed: u8) -> PoolTx {
        let mut input = input.clone();
        input.path = self.tree.path(input.position).unwrap();
        let out = create_note(
            &self.bob.address(),
            input.note.value - FEE,
            b"order",
            &[seed; 32],
        )
        .unwrap();
        build_pool_tx(
            &self.chain,
            self.tree.root(),
            &[input],
            &[out],
            FEE,
            None,
            None,
            [seed; 32],
        )
        .unwrap()
    }
}

/// The published clean set: a decoy and note A.
fn clean_set(a: &SpendInput) -> (Digest, CleanLeaf) {
    let mut set = NoteTree::new();
    let (_, decoy) = create_note(
        &SpendingKey::from_seed(&[9; 32]).address(),
        1,
        b"",
        &[9; 32],
    )
    .unwrap();
    set.append(decoy.cm);
    let position = set.append(a.note.commitment());
    (
        set.root(),
        CleanLeaf {
            position,
            siblings: set.path(position).unwrap(),
        },
    )
}

/// What a recipient does: check the proof, then have the node accept this very transaction.
fn recipient_accepts(
    w: &mut World,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted: Digest,
) -> Result<(), String> {
    verify_pool_innocence(&w.chain, tx, poi, &[accepted]).map_err(|e| e.to_string())?;
    w.submit(tx)
        .then_some(())
        .ok_or_else(|| "the network did not accept this payment".to_owned())
}

/// Proves CLAIM-PRIV-02: a proof about clean note A cannot vouch for a payment that spends dirty
/// note B, whether it names A's nullifier or claims B's; the honest payment from A is accepted
/// and settles through the node.
#[test]
fn a_proof_about_clean_note_a_cannot_vouch_for_a_spend_of_note_b() {
    let mut w = World::new("a_for_b");
    let a = w.deposit(1_000, 0x11);
    let b = w.deposit(2_000, 0x12);
    let (root, leaf_a) = clean_set(&a);

    // Allowed: paying from A with A's proof.
    let tx_a = w.pay_bob(&a, 0x21);
    let mut a_in = a.clone();
    a_in.path = w.tree.path(a.position).unwrap();
    let poi_a = prove_pool_innocence(
        &w.chain,
        &tx_a,
        std::slice::from_ref(&a_in),
        std::slice::from_ref(&leaf_a),
        root,
        [1; 32],
    )
    .unwrap();

    // Refused: the wallet can't build a proof for B (not in the set), nor pass A off as B's input.
    let tx_b = w.pay_bob(&b, 0x22);
    let mut b_in = b.clone();
    b_in.path = w.tree.path(b.position).unwrap();
    assert!(
        prove_pool_innocence(
            &w.chain,
            &tx_b,
            std::slice::from_ref(&b_in),
            std::slice::from_ref(&leaf_a),
            root,
            [2; 32]
        )
        .is_err()
    );
    assert!(
        prove_pool_innocence(
            &w.chain,
            &tx_b,
            std::slice::from_ref(&a_in),
            std::slice::from_ref(&leaf_a),
            root,
            [2; 32]
        )
        .is_err()
    );

    // A cheating wallet proves A's cleanliness bound to B's payment directly: the proof names A's
    // nullifier, which B's payment does not spend.
    let witness_a = CleanOriginWitness::from_note(
        &a.note,
        a.ask,
        a.nk,
        a.position,
        leaf_a.position,
        leaf_a.siblings.clone(),
    );
    let (st, pf) = prove_clean_origin(root, &witness_a, tx_b.tx_id(&w.chain).0, [3; 32]).unwrap();
    assert_eq!(
        st.spend_nullifier,
        nullifier(&a.note.commitment(), &a.nk, a.position)
    );
    let forged = PoolInnocence {
        proofs: vec![(st.clone(), pf.clone())],
    };
    assert_eq!(
        verify_pool_innocence(&w.chain, &tx_b, &forged, &[root]),
        Err(InnocenceError::NullifierNotCovered)
    );
    // ...and relabelling it with B's nullifier breaks the proof.
    let mut relabelled = st;
    relabelled.spend_nullifier = tx_b.nullifiers[0];
    let forged = PoolInnocence {
        proofs: vec![(relabelled, pf)],
    };
    assert!(matches!(
        verify_pool_innocence(&w.chain, &tx_b, &forged, &[root]),
        Err(InnocenceError::CleanOrigin(_))
    ));
    assert!(recipient_accepts(&mut w, &tx_b, &forged, root).is_err());

    // The honest payment passes the recipient's check and the node settles it.
    assert_eq!(recipient_accepts(&mut w, &tx_a, &poi_a, root), Ok(()));
}

/// Proves CLAIM-PRIV-02: a proof cannot be replayed onto another transaction, clean note A
/// vouches for one payment only, and a payer cannot show the recipient one payment while
/// settling another.
#[test]
fn a_proof_of_innocence_cannot_be_replayed_or_reused() {
    let mut w = World::new("replay");
    let a = w.deposit(1_000, 0x31);
    let b = w.deposit(2_000, 0x32);
    let (root, leaf_a) = clean_set(&a);
    let mut a_in = a.clone();
    a_in.path = w.tree.path(a.position).unwrap();

    let tx1 = w.pay_bob(&a, 0x41);
    let tx2 = w.pay_bob(&a, 0x42);
    assert_ne!(tx1.tx_id(&w.chain), tx2.tx_id(&w.chain));
    let poi1 = prove_pool_innocence(
        &w.chain,
        &tx1,
        std::slice::from_ref(&a_in),
        std::slice::from_ref(&leaf_a),
        root,
        [4; 32],
    )
    .unwrap();
    // Refused: tx1's proof shown with tx2 (same note, another payment).
    assert_eq!(
        verify_pool_innocence(&w.chain, &tx2, &poi1, &[root]),
        Err(InnocenceError::NotThisTransaction)
    );
    // Refused: the proof with its binding rewritten to tx2 no longer verifies.
    let mut rebound = poi1.clone();
    rebound.proofs[0].0.tx_binding = tx2.tx_id(&w.chain).0;
    assert!(matches!(
        verify_pool_innocence(&w.chain, &tx2, &rebound, &[root]),
        Err(InnocenceError::CleanOrigin(_))
    ));

    // A payer shows the recipient tx1 and its valid proof, but settles a payment spending A
    // elsewhere first. The recipient's check passes on paper; the network refuses tx1 (A's
    // nullifier is spent), so the recipient refuses the payment.
    let elsewhere = w.pay_bob(&a, 0x43);
    assert!(w.submit(&elsewhere));
    assert_eq!(
        verify_pool_innocence(&w.chain, &tx1, &poi1, &[root]),
        Ok(())
    );
    assert!(recipient_accepts(&mut w, &tx1, &poi1, root).is_err());

    // A has now been spent, so it can vouch for no further payment: a fresh proof for a new
    // payment from A is valid on paper, and the network refuses the payment.
    let tx3 = w.pay_bob(&a, 0x44);
    a_in.path = w.tree.path(a.position).unwrap();
    let poi3 = prove_pool_innocence(
        &w.chain,
        &tx3,
        std::slice::from_ref(&a_in),
        std::slice::from_ref(&leaf_a),
        root,
        [5; 32],
    )
    .unwrap();
    assert!(recipient_accepts(&mut w, &tx3, &poi3, root).is_err());

    // Allowed: the dirty note still moves (validators stay neutral), but without a proof.
    assert!(w.submit(&w.pay_bob(&b, 0x45)));
}
