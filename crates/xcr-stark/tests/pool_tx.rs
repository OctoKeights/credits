//! Pool transactions: deposit, transfer and withdrawal round-trip through their encoding,
//! verify, and are bound to every public field.

use xcr_crypto::{Keypair, SignatureScheme};
use xcr_stark::pool::{NoteFrontier, NoteTree, SpendingKey, create_note};
use xcr_stark::pool_air::SpendInput;
use xcr_stark::pool_tx::{
    Deposit, PoolTx, Withdrawal, address_from_uri, address_to_uri, build_pool_tx,
};
use xcr_types::Address;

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
        .sign_publishing_key_bundle(tx.tx_id().as_bytes())
        .unwrap();
    tx.deposit.as_mut().unwrap().signature = sig.to_bytes();
    let bytes = tx.to_bytes();
    eprintln!("deposit tx: {} bytes", bytes.len());
    let tx = PoolTx::from_bytes(&bytes).unwrap();
    assert_eq!(tx.verify_proof(), Ok(()));
    assert!(
        pocket
            .public_key()
            .verify(tx.tx_id().as_bytes(), &tx.deposit_signature().unwrap())
    );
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
        assert!(bad.verify_proof().is_err());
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
    assert_eq!(tx2.verify_proof(), Ok(()));
    assert_eq!(tx2.value_balance(), Some(390));
    let mut redirected = tx2.clone();
    redirected.withdrawal.as_mut().unwrap().to = Address::from_bytes([8; 32]);
    assert!(redirected.verify_proof().is_err());

    // Amounts that don't add up can't be built.
    let to_bob = create_note(&bob.address(), 600, b"", &[6; 32]).unwrap();
    assert!(build_pool_tx(tree.root(), &[input], &[to_bob], 10, None, None, [8; 32]).is_err());
}
