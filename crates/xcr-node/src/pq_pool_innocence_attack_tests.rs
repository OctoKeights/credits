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
//!
//! A clean-set publisher then carries proofs forward (§4 item 6): it adds the outputs of a payment
//! whose every input proved clean against one of its roots, and nothing for a proof against
//! another set, a partial proof, a replayed proof, a payment admitted twice, or outputs a dirty
//! payment duplicated.

use xcr_crypto::{Keypair, SignatureScheme};
use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_stark::clean_origin::{CleanOriginWitness, prove_clean_origin};
use xcr_stark::pool::{NoteTree, SpendingKey, create_note, nullifier};
use xcr_stark::pool_air::SpendInput;
use xcr_stark::pool_innocence::{
    CarryError, CleanLeaf, CleanSet, InnocenceError, PoolInnocence, prove_pool_innocence,
    verify_pool_innocence,
};
use xcr_stark::pool_tx::{Deposit, PoolTx, build_pool_tx, note_from_bytes};
use xcr_stark::rpo::Digest;
use xcr_storage::{PersistentLedger, WalRecord};
use xcr_types::{Amount, ChainDomain, PocketState};

use crate::pq_pool::execute_pq_pool_rpc;

const FEE: u64 = 10;

fn alice() -> SpendingKey {
    SpendingKey::from_seed(&[0xa2; 32])
}

fn bob() -> SpendingKey {
    SpendingKey::from_seed(&[0xa3; 32])
}

struct World {
    _dir: std::path::PathBuf,
    chain: ChainDomain,
    ledger: PersistentLedger,
    fees: i64,
    pocket: Keypair,
    alice: SpendingKey,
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
            alice: alice(),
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
        self.note_of(&alice(), position)
    }

    /// The pool's note commitments in order, as the node serves them.
    fn pool(&self) -> Vec<Digest> {
        self.ledger
            .pq_pool_notes
            .iter()
            .map(|n| note_from_bytes(n).unwrap().cm)
            .collect()
    }

    /// `key`'s note at `position`, as a spend input.
    fn note_of(&self, key: &SpendingKey, position: u32) -> SpendInput {
        let enc = note_from_bytes(&self.ledger.pq_pool_notes[position as usize]).unwrap();
        SpendInput {
            note: key.incoming_viewing_key().decrypt(&enc).unwrap(),
            position,
            path: Vec::new(),
            ask: key.ask,
            nk: key.nk,
        }
    }

    /// The node's note tree, rebuilt from its notes.
    fn node_tree(&self) -> NoteTree {
        let mut t = NoteTree::new();
        for cm in self.pool() {
            t.append(cm);
        }
        t
    }

    /// A payment spending `inputs` (with fresh paths against the node's tree) into `outs`
    /// (`(to, value, seed)`), the rest going to the fee. Returns it and its inputs.
    fn pay(
        &self,
        inputs: &[&SpendInput],
        outs: &[(&SpendingKey, u64, u8)],
    ) -> (PoolTx, Vec<SpendInput>) {
        let tree = self.node_tree();
        let inputs: Vec<SpendInput> = inputs
            .iter()
            .map(|i| {
                let mut i = (*i).clone();
                i.path = tree.path(i.position).unwrap();
                i
            })
            .collect();
        let outs: Vec<_> = outs
            .iter()
            .map(|(to, v, seed)| create_note(&to.address(), *v, b"", &[*seed; 32]).unwrap())
            .collect();
        let fee = inputs.iter().map(|i| i.note.value).sum::<u64>()
            - outs.iter().map(|(n, _)| n.value).sum::<u64>();
        let seed = outs[0].0.r[0].value() as u8;
        let tx = build_pool_tx(
            &self.chain,
            tree.root(),
            &inputs,
            &outs,
            fee,
            None,
            None,
            [seed; 32],
        )
        .unwrap();
        (tx, inputs)
    }

    /// A payment to Bob spending `input`, all but the fee.
    fn pay_bob(&self, input: &SpendInput, seed: u8) -> PoolTx {
        let bob = bob();
        self.pay(&[input], &[(&bob, input.note.value - FEE, seed)])
            .0
    }
}

/// The published clean set: a decoy and note A.
fn clean_set(a: &SpendInput) -> (Digest, CleanLeaf) {
    let set = publisher(&[a]);
    (
        set.root(),
        set.leaf(&a.note.commitment(), a.position).unwrap(),
    )
}

/// A publisher whose set holds a decoy and the pool notes `clean`.
fn publisher(clean: &[&SpendInput]) -> CleanSet {
    let (_, decoy) = create_note(
        &SpendingKey::from_seed(&[9; 32]).address(),
        1,
        b"",
        &[9; 32],
    )
    .unwrap();
    let mut notes = vec![(decoy.cm, u32::MAX)];
    notes.extend(clean.iter().map(|i| (i.note.commitment(), i.position)));
    CleanSet::from_notes(&notes)
}

/// Proves every input of `tx` against `set`.
fn prove(w: &World, tx: &PoolTx, inputs: &[SpendInput], set: &CleanSet, seed: u8) -> PoolInnocence {
    let leaves: Vec<_> = inputs
        .iter()
        .map(|i| set.leaf(&i.note.commitment(), i.position).unwrap())
        .collect();
    prove_pool_innocence(&w.chain, tx, inputs, &leaves, set.root(), [seed; 32]).unwrap()
}

/// What a publisher does to carry a payment forward: check the proofs against its own roots,
/// have the node accept this very payment, then add the outputs at their pool positions.
fn admit(
    w: &mut World,
    set: &mut CleanSet,
    tx: &PoolTx,
    poi: &PoolInnocence,
) -> Result<usize, String> {
    verify_pool_innocence(&w.chain, tx, poi, set.roots()).map_err(|e| e.to_string())?;
    if !w.submit(tx) {
        return Err("the network did not accept this payment".into());
    }
    let pool = w.pool();
    set.carry_forward(&w.chain, tx, poi, &pool)
        .map_err(|e| e.to_string())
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

/// Proves CLAIM-PRIV-03: a publisher carries a proven payment forward to its outputs, so the
/// money received and the change prove clean again (allowed: Bob then pays onward with a proof
/// against the new root, and Alice spends her change with one); admitting the payment again adds
/// nothing.
#[test]
fn a_publisher_carries_a_proven_payment_forward_to_its_outputs() {
    let mut w = World::new("carry");
    let a = w.deposit(1_000, 0x51);
    let mut set = publisher(&[&a]);
    let first_root = set.root();
    let (alice, bob) = (alice(), bob());

    // Alice pays Bob 600 from A, with 380 change.
    let (tx, inputs) = w.pay(&[&a], &[(&bob, 600, 0x52), (&alice, 380, 0x53)]);
    let poi = prove(&w, &tx, &inputs, &set, 1);
    assert_eq!(admit(&mut w, &mut set, &tx, &poi), Ok(2));
    assert_eq!(set.roots().len(), 2);
    let pool = w.pool();
    let at = |cm: &Digest| pool.iter().position(|c| c == cm).unwrap() as u32;
    let (to_bob, change) = (at(&tx.outputs[0].cm), at(&tx.outputs[1].cm));
    assert!(set.contains(&tx.outputs[0].cm, to_bob) && set.contains(&tx.outputs[1].cm, change));

    // Outputs added twice: the same payment again adds nothing and publishes no root.
    assert_eq!(admit(&mut w, &mut set, &tx, &poi), Ok(0));
    assert_eq!(set.roots().len(), 2);

    // Bob's received note and Alice's change now prove clean, and their payments are accepted by
    // a recipient that trusts the publisher's latest root; the old root still counts too.
    let bob_note = w.note_of(&bob, to_bob);
    let (onward, inputs) = w.pay(&[&bob_note], &[(&alice, 590, 0x54)]);
    let poi = prove(&w, &onward, &inputs, &set, 2);
    assert_eq!(
        verify_pool_innocence(&w.chain, &onward, &poi, &[set.root()]),
        Ok(())
    );
    assert!(w.submit(&onward));
    let change_note = w.note_of(&alice, change);
    let (spend_change, inputs) = w.pay(&[&change_note], &[(&bob, 370, 0x55)]);
    let poi = prove(&w, &spend_change, &inputs, &set, 3);
    assert_eq!(admit(&mut w, &mut set, &spend_change, &poi), Ok(1));
    assert!(set.roots().contains(&first_root));
}

/// Proves CLAIM-PRIV-03: a publisher adds nothing for a proof against another set's root, a
/// partial proof that leaves a spent note uncovered, a proof replayed from another payment, or
/// outputs that a dirty payment duplicated in the pool.
#[test]
fn a_publisher_refuses_foreign_partial_replayed_and_duplicated_proofs() {
    let mut w = World::new("carry_refused");
    let a = w.deposit(1_000, 0x61);
    let b = w.deposit(2_000, 0x62);
    let c = w.deposit(1_000, 0x63);
    let mut set = publisher(&[&a, &c]);
    let other = publisher(&[&a, &b, &c]);
    let (alice, bob) = (alice(), bob());
    let leaves_before = set.len();

    // Another set's root: a valid proof, but not against this publisher's set.
    let (tx, inputs) = w.pay(&[&a], &[(&bob, 980, 0x64)]);
    let foreign = prove(&w, &tx, &inputs, &other, 4);
    assert!(admit(&mut w, &mut set, &tx, &foreign).is_err());
    assert_eq!(
        set.carry_forward(&w.chain, &tx, &foreign, &w.pool()),
        Err(CarryError::Innocence(InnocenceError::RootNotAccepted))
    );

    // A partial proof: the payment spends A and dirty B; only A is proven.
    let (mixed, inputs) = w.pay(&[&a, &b], &[(&bob, 2_970, 0x65)]);
    let full = prove(&w, &mixed, &inputs, &other, 5);
    let partial = PoolInnocence {
        proofs: vec![full.proofs[0].clone()],
    };
    assert!(admit(&mut w, &mut set, &mixed, &partial).is_err());
    assert_eq!(
        set.carry_forward(&w.chain, &mixed, &partial, &w.pool()),
        Err(CarryError::Innocence(InnocenceError::WrongProofCount))
    );

    // A replayed proof: A's honest proof for one payment, shown with another payment from A.
    let (tx1, inputs1) = w.pay(&[&a], &[(&bob, 980, 0x66)]);
    let poi1 = prove(&w, &tx1, &inputs1, &set, 6);
    let (tx2, _) = w.pay(&[&a], &[(&alice, 980, 0x67)]);
    assert!(admit(&mut w, &mut set, &tx2, &poi1).is_err());
    assert_eq!(
        set.carry_forward(&w.chain, &tx2, &poi1, &w.pool()),
        Err(CarryError::Innocence(InnocenceError::NotThisTransaction))
    );
    assert_eq!(set.len(), leaves_before);

    // Duplicated outputs: Alice settles a payment from dirty B whose output is the very note
    // she then pays from clean C. The commitment now sits twice in the pool, so neither copy is
    // added; and C's honest proof never makes B's copy clean.
    let (dirty, _) = w.pay(&[&b], &[(&bob, 500, 0x68), (&alice, 1_480, 0x69)]);
    assert!(w.submit(&dirty));
    let (clean_tx, inputs) = w.pay(&[&c], &[(&bob, 500, 0x68), (&alice, 480, 0x6a)]);
    assert_eq!(clean_tx.outputs[0].cm, dirty.outputs[0].cm);
    let poi = prove(&w, &clean_tx, &inputs, &set, 7);
    assert_eq!(
        admit(&mut w, &mut set, &clean_tx, &poi),
        Err(CarryError::AmbiguousOutput.to_string())
    );
    assert_eq!(set.len(), leaves_before);
}
