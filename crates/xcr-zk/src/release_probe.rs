//! Every accept, refuse, and numeric decision in this crate, on fixed inputs.
//!
//! Range proofs run on the CPU. Nothing here opens a socket or reads a wallet file.

use xcr_crypto::{EdwardsPoint, Keypair, Scalar, SignatureScheme};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState};

use crate::bulletproof::{BulletproofRange64, InnerProductProof};
use crate::light_client::{
    AuthenticatedStateTree, EpochStateHeader, StateInclusionProof, StateLeaf, SuccinctEpochProof,
};
use crate::range_proof::{ConfidentialTransferProof, PedersenCommitment, RangeProof64};
use crate::{BlindedCommitment, EncryptedIso20022Receipt, Iso20022Memo};

/// The crate's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let mut lines = vec!["component xcr-zk bulletproof=accept commitment-flip=refuse width=gated"
        .to_owned()];
    lines.push(commitment_line()?);
    lines.push(range_line()?);
    lines.push(bulletproof_line()?);
    lines.push(transfer_line()?);
    lines.push(memo_line()?);
    lines.push(light_line()?);
    Ok(lines)
}

fn order_two() -> Result<EdwardsPoint, String> {
    let mut bytes = [0xffu8; 32];
    bytes[0] = 0xec;
    bytes[31] = 0x7f;
    EdwardsPoint::from_bytes(&bytes).ok_or_else(|| "zk.pedersen the order-2 point did not decode".into())
}

fn commitment_line() -> Result<String, String> {
    let blind = [0x3cu8; 32];
    let amount = Amount::from_bits(5);
    let commit = BlindedCommitment::commit(amount, &blind);
    if !commit.verify_opening(amount, &blind) {
        return Err("zk.commit the opening of a commitment was refused".into());
    }
    if commit.verify_opening(Amount::from_bits(0), &blind)
        || commit.verify_opening(amount, &[0u8; 32])
        || commit.verify_opening(Amount::ZERO, &[0u8; 32])
    {
        return Err("zk.commit a wrong amount or blinding opened a commitment".into());
    }
    let zero = BlindedCommitment::commit(Amount::ZERO, &[0u8; 32]);
    if !zero.verify_opening(Amount::ZERO, &[0u8; 32]) || zero == commit {
        return Err("zk.commit a zero commitment did not open, or matched a nonzero one".into());
    }

    let gamma = Scalar::from_u64(7);
    let ped = PedersenCommitment::commit(amount, gamma);
    let bytes = ped.to_bytes();
    if PedersenCommitment::from_bytes(&bytes) != Some(ped) || !ped.is_torsion_free() {
        return Err("zk.pedersen a commitment did not round-trip or was not torsion-free".into());
    }
    let mut flipped = bytes;
    flipped[0] ^= 1;
    if PedersenCommitment::from_bytes(&flipped).is_some() && flipped == bytes {
        return Err("zk.pedersen flipping a byte left the encoding unchanged".into());
    }
    if PedersenCommitment::from_bytes(&[0xff; 32]).is_some() {
        return Err("zk.pedersen a non-point encoding was accepted".into());
    }
    let identity = PedersenCommitment(EdwardsPoint::identity());
    if !identity.is_torsion_free()
        || PedersenCommitment::from_bytes(&identity.to_bytes()).is_none()
    {
        return Err("zk.pedersen the identity commitment was refused".into());
    }
    let torsion = PedersenCommitment(order_two()?);
    if torsion.is_torsion_free() || PedersenCommitment::from_bytes(&torsion.to_bytes()).is_some() {
        return Err("zk.pedersen a small-order commitment was accepted".into());
    }
    if PedersenCommitment::from_bytes(&[0u8; 32]).is_some() {
        return Err("zk.pedersen the order-4 encoding was accepted".into());
    }
    Ok("zk.commit open=accept wrong=refuse pedersen=torsion-gated".into())
}

fn range_line() -> Result<String, String> {
    let gamma = Scalar::from_u64(7);
    let entropy = [0x52u8; 32];
    if RangeProof64::prove(Amount::from_bits(1), gamma, 0, &entropy).is_some()
        || RangeProof64::prove(Amount::from_bits(1), gamma, 65, &entropy).is_some()
    {
        return Err("zk.range a proof with width 0 or 65 was produced".into());
    }
    if RangeProof64::prove(Amount::from_bits(2), gamma, 1, &entropy).is_some() {
        return Err("zk.range an amount that does not fit the width was proved".into());
    }
    let (commit, proof) =
        RangeProof64::prove(Amount::from_bits(1), gamma, 1, &entropy)
            .ok_or_else(|| "zk.range a one-bit proof of amount 1 was not produced".to_owned())?;
    if !proof.verify(&commit) {
        return Err("zk.range a one-bit proof was refused".into());
    }
    let (zero_c, zero_p) =
        RangeProof64::prove(Amount::ZERO, gamma, 1, &entropy)
            .ok_or_else(|| "zk.range a one-bit proof of amount 0 was not produced".to_owned())?;
    if !zero_p.verify(&zero_c) || zero_c == commit {
        return Err("zk.range a proof of zero was refused or matched a proof of one".into());
    }
    let (wide_c, wide_p) = RangeProof64::prove(Amount::from_bits(1), gamma, 64, &entropy)
        .ok_or_else(|| "zk.range a 64-bit proof was not produced".to_owned())?;
    if !wide_p.verify(&wide_c) {
        return Err("zk.range a 64-bit proof was refused".into());
    }
    let mut short = proof.clone();
    short.bits.clear();
    if short.verify(&commit) {
        return Err("zk.range a proof with no bits was accepted".into());
    }
    let mut bad_width = proof.clone();
    bad_width.bit_width = 0;
    if bad_width.verify(&commit) {
        return Err("zk.range a proof claiming width 0 was accepted".into());
    }
    let other = flipped_commitment(&commit.to_bytes())
        .ok_or_else(|| "zk.range no flipped commitment byte decoded".to_owned())?;
    if proof.verify(&other) {
        return Err("zk.range a proof verified under a flipped commitment".into());
    }
    Ok("zk.range width=1-and-64 accept illegal=none flipped=refuse".into())
}

fn bulletproof_line() -> Result<String, String> {
    let gamma = Scalar::from_u64(7);
    let entropy = [0x42u8; 32];
    for width in [0usize, 1, 7, 9, 63, 65, 128] {
        if BulletproofRange64::prove(Amount::from_bits(1), gamma, width, &entropy).is_some() {
            return Err(format!("zk.bulletproof prove accepted illegal width {width}"));
        }
        if BulletproofRange64::from_bytes(&[], width).is_some() {
            return Err(format!("zk.bulletproof from_bytes accepted illegal width {width}"));
        }
    }
    if BulletproofRange64::prove(Amount::from_bits(256), gamma, 8, &entropy).is_some() {
        return Err("zk.bulletproof an amount past an 8-bit width was proved".into());
    }
    let (commit, proof) = BulletproofRange64::prove(Amount::from_bits(1), gamma, 8, &entropy)
        .ok_or_else(|| "zk.bulletproof a proof of amount 1 was not produced".to_owned())?;
    if !proof.verify(&commit, 8) {
        return Err("zk.bulletproof a proof was refused".into());
    }
    if proof.verify(&commit, 0) || proof.verify(&commit, 7) || proof.verify(&commit, 64) {
        return Err("zk.bulletproof a proof verified at a width it was not built for".into());
    }
    let other = flipped_commitment(&commit.to_bytes())
        .ok_or_else(|| "zk.bulletproof no flipped commitment byte decoded".to_owned())?;
    if proof.verify(&other, 8) {
        return Err("zk.bulletproof a proof verified under a flipped commitment".into());
    }
    let torsion = PedersenCommitment(order_two()?);
    if proof.verify(&torsion, 8) {
        return Err("zk.bulletproof a proof verified under a small-order commitment".into());
    }
    let bytes = proof.to_bytes();
    if bytes.len() != (9 + 2 * 3) * 32 {
        return Err("zk.bulletproof an 8-bit proof had the wrong encoded length".into());
    }
    let decoded = BulletproofRange64::from_bytes(&bytes, 8)
        .ok_or_else(|| "zk.bulletproof a proof did not round-trip".to_owned())?;
    if !decoded.verify(&commit, 8) {
        return Err("zk.bulletproof a decoded proof was refused".into());
    }
    if BulletproofRange64::from_bytes(&bytes[..bytes.len() - 1], 8).is_some()
        || BulletproofRange64::from_bytes(&bytes, 64).is_some()
        || BulletproofRange64::from_bytes(&[], 8).is_some()
    {
        return Err("zk.bulletproof a truncated or wrong-width encoding was accepted".into());
    }
    let mut bad_scalar = bytes.clone();
    for b in &mut bad_scalar[128..160] {
        *b = 0xff;
    }
    if BulletproofRange64::from_bytes(&bad_scalar, 8).is_some() {
        return Err("zk.bulletproof a non-canonical scalar in a proof was accepted".into());
    }
    if !BulletproofRange64::verify_batch(&[], 8, &entropy) {
        return Err("zk.bulletproof an empty batch was refused".into());
    }
    if !BulletproofRange64::verify_batch(&[(&commit, &proof)], 8, &entropy) {
        return Err("zk.bulletproof a one-proof batch was refused".into());
    }
    if BulletproofRange64::verify_batch(&[(&other, &proof)], 8, &entropy) {
        return Err("zk.bulletproof a batch accepted a flipped commitment".into());
    }
    if BulletproofRange64::verify_batch(&[(&commit, &proof)], 7, &entropy) {
        return Err("zk.bulletproof a batch accepted an illegal width".into());
    }
    let (commit2, proof2) = BulletproofRange64::prove(Amount::ZERO, gamma, 8, &entropy)
        .ok_or_else(|| "zk.bulletproof a proof of zero was not produced".to_owned())?;
    if !proof2.verify(&commit2, 8)
        || !BulletproofRange64::verify_batch(
            &[(&commit, &proof), (&commit2, &proof2)],
            8,
            &entropy,
        )
    {
        return Err("zk.bulletproof a two-proof batch was refused".into());
    }
    if BulletproofRange64::verify_batch(
        &[(&commit, &proof), (&other, &proof2)],
        8,
        &entropy,
    ) {
        return Err("zk.bulletproof a two-proof batch accepted a flipped commitment".into());
    }
    let mut truncated = proof.clone();
    truncated.ipa.l_vec.pop();
    if truncated.verify(&commit, 8) {
        return Err("zk.bulletproof a proof with a short inner product was accepted".into());
    }

    let g = EdwardsPoint::basepoint_b();
    let h = EdwardsPoint::pedersen_generator_h();
    let u = EdwardsPoint::mul_basepoint_ct(&Scalar::from_u64(3));
    let a = vec![Scalar::from_u64(2), Scalar::from_u64(5)];
    let b = vec![Scalar::from_u64(7), Scalar::from_u64(11)];
    let ip = a[0] * b[0] + a[1] * b[1];
    let p = EdwardsPoint::vartime_multiscalar_mul_with_tables(
        &[],
        &[(a[0], g), (a[1], g), (b[0], h), (b[1], h), (ip, u)],
    );
    let seed = [9u8; 32];
    let ipa = InnerProductProof::prove(
        vec![g, g],
        vec![h, h],
        &u,
        a.clone(),
        b.clone(),
        seed,
    );
    if !ipa.verify(&[g, g], &[h, h], &u, &p, seed) {
        return Err("zk.bulletproof an inner-product proof was refused".into());
    }
    if ipa.verify(&[], &[], &u, &p, seed) || ipa.verify(&[g], &[h, h], &u, &p, seed) {
        return Err("zk.bulletproof an inner-product proof accepted a bad generator count".into());
    }
    if ipa.verify(&[g, g], &[h, h], &order_two()?, &p, seed) {
        return Err("zk.bulletproof an inner-product proof accepted a small-order base".into());
    }
    let one = InnerProductProof::prove(
        vec![g],
        vec![h],
        &u,
        vec![Scalar::from_u64(4)],
        vec![Scalar::from_u64(6)],
        [1u8; 32],
    );
    let p1 = EdwardsPoint::vartime_multiscalar_mul_with_tables(
        &[],
        &[
            (Scalar::from_u64(4), g),
            (Scalar::from_u64(6), h),
            (Scalar::from_u64(24), u),
        ],
    );
    if !one.verify(&[g], &[h], &u, &p1, [1u8; 32]) {
        return Err("zk.bulletproof a one-element inner product was refused".into());
    }
    let (wide_commit, wide_proof) =
        BulletproofRange64::prove(Amount::from_bits(1), gamma, 64, &entropy)
            .ok_or_else(|| "zk.bulletproof a 64-bit proof of amount 1 was not produced".to_owned())?;
    if !wide_proof.verify(&wide_commit, 64) {
        return Err("zk.bulletproof a 64-bit proof was refused".into());
    }
    if wide_proof.to_bytes().len() != BulletproofRange64::SERIALIZED_SIZE_64BIT {
        return Err("zk.bulletproof a 64-bit proof was not 672 bytes".into());
    }
    let wide_flipped = flipped_commitment(&wide_commit.to_bytes())
        .ok_or_else(|| "zk.bulletproof no flipped 64-bit commitment byte decoded".to_owned())?;
    if wide_proof.verify(&wide_flipped, 64) {
        return Err("zk.bulletproof a 64-bit proof verified under a flipped commitment".into());
    }
    if BulletproofRange64::from_bytes(&wide_proof.to_bytes(), 64)
        .is_none_or(|decoded| !decoded.verify(&wide_commit, 64))
    {
        return Err("zk.bulletproof a 64-bit proof did not round-trip".into());
    }
    Ok("zk.bulletproof prove=accept flipped=refuse illegal-width=none batch=accept".into())
}

fn flipped_commitment(bytes: &[u8; 32]) -> Option<PedersenCommitment> {
    for i in 0..32 {
        let mut tweaked = *bytes;
        tweaked[i] ^= 1;
        if let Some(point) = PedersenCommitment::from_bytes(&tweaked) {
            if point.to_bytes() != *bytes {
                return Some(point);
            }
        }
    }
    None
}

fn transfer_line() -> Result<String, String> {
    let entropy = [0x71u8; 32];
    let inputs = [(Amount::from_bits(10), Scalar::from_u64(3))];
    let outputs = [(Amount::from_bits(7), 8u8)];
    let fee = Amount::from_bits(3);
    if ConfidentialTransferProof::create(&[], &outputs, fee, &entropy).is_some()
        || ConfidentialTransferProof::create(&inputs, &[], fee, &entropy).is_some()
    {
        return Err("zk.transfer an empty input or output list produced a proof".into());
    }
    if ConfidentialTransferProof::create(&inputs, &outputs, Amount::from_bits(2), &entropy).is_some()
    {
        return Err("zk.transfer a proof that does not conserve value was produced".into());
    }
    if ConfidentialTransferProof::create(&inputs, &[(Amount::from_bits(7), 0)], fee, &entropy)
        .is_some()
    {
        return Err("zk.transfer a proof with an illegal output width was produced".into());
    }
    let proof = ConfidentialTransferProof::create(&inputs, &outputs, fee, &entropy)
        .ok_or_else(|| "zk.transfer a conserving proof was not produced".to_owned())?;
    if !proof.verify() {
        return Err("zk.transfer a conserving proof was refused".into());
    }
    let mut over = proof.clone();
    over.public_fee = Amount::from_bits(4);
    if over.verify() {
        return Err("zk.transfer a proof with a changed fee was accepted".into());
    }
    let mut empty = proof.clone();
    empty.inputs.clear();
    if empty.verify() {
        return Err("zk.transfer a proof with no inputs was accepted".into());
    }
    let mut no_out = proof.clone();
    no_out.outputs.clear();
    if no_out.verify() {
        return Err("zk.transfer a proof with no outputs was accepted".into());
    }
    let mut flipped = proof.clone();
    let bytes = flipped.outputs[0].0.to_bytes();
    let other = flipped_commitment(&bytes)
        .ok_or_else(|| "zk.transfer no flipped output commitment decoded".to_owned())?;
    flipped.outputs[0].0 = other;
    if flipped.verify() {
        return Err("zk.transfer a proof with a flipped output commitment was accepted".into());
    }
    let mut torsion = proof.clone();
    torsion.inputs[0] = PedersenCommitment(order_two()?);
    if torsion.verify() {
        return Err("zk.transfer a proof with a small-order input was accepted".into());
    }
    Ok("zk.transfer conserve=accept mismatch=none fee-flip=refuse".into())
}

fn memo_line() -> Result<String, String> {
    let memo = Iso20022Memo {
        message_id: "PACS-1".to_owned(),
        purpose_code: *b"GDDS",
        jurisdiction: "AU".to_owned(),
        invoice_ref: "INV-1".to_owned(),
        tax_amount: Amount::from_bits(250),
    };
    let empty = Iso20022Memo {
        message_id: String::new(),
        purpose_code: [0u8; 4],
        jurisdiction: String::new(),
        invoice_ref: String::new(),
        tax_amount: Amount::ZERO,
    };
    let max_tax = Iso20022Memo {
        tax_amount: Amount::from_bits(u64::MAX),
        ..memo.clone()
    };
    for item in [&memo, &empty, &max_tax] {
        let back = Iso20022Memo::deserialize(&item.serialize());
        if back.as_ref() != Some(item) {
            return Err("zk.memo a memo did not round-trip".into());
        }
    }
    if Iso20022Memo::deserialize(&[]).is_some()
        || Iso20022Memo::deserialize(&memo.serialize()[..memo.serialize().len() - 1]).is_some()
    {
        return Err("zk.memo an empty or truncated memo was accepted".into());
    }
    let mut extra = memo.serialize();
    extra.push(0);
    if Iso20022Memo::deserialize(&extra).is_some() {
        return Err("zk.memo a memo with a trailing byte was accepted".into());
    }
    let mut bad_utf = empty.serialize();
    bad_utf[0..4].copy_from_slice(&1u32.to_le_bytes());
    bad_utf.insert(4, 0xff);
    if Iso20022Memo::deserialize(&bad_utf).is_some() {
        return Err("zk.memo a memo with a non-utf8 string was accepted".into());
    }

    let key = [0x55u8; 32];
    let wrong = [0x66u8; 32];
    let nonce = [0x12u8; 16];
    let receipt = EncryptedIso20022Receipt::encrypt(&memo, &key, nonce);
    if receipt.decrypt(&key) != Some(memo.clone()) {
        return Err("zk.memo a receipt did not open under its key".into());
    }
    if receipt.decrypt(&wrong).is_some() {
        return Err("zk.memo a receipt opened under a different key".into());
    }
    let mut tag = receipt.clone();
    tag.auth_tag.0[0] ^= 1;
    if tag.decrypt(&key).is_some() {
        return Err("zk.memo a receipt with a flipped tag opened".into());
    }
    let mut body = receipt.clone();
    if body.ciphertext.is_empty() {
        return Err("zk.memo the sample memo encrypted to nothing".into());
    }
    body.ciphertext[0] ^= 1;
    if body.decrypt(&key).is_some() {
        return Err("zk.memo a receipt with a flipped ciphertext byte opened".into());
    }
    let blank = EncryptedIso20022Receipt::encrypt(&empty, &key, [0u8; 16]);
    if blank.decrypt(&key) != Some(empty) {
        return Err("zk.memo an empty memo did not open".into());
    }
    Ok("zk.memo round-trip=accept truncated=refuse wrong-key=refuse".into())
}

fn light_line() -> Result<String, String> {
    let empty = AuthenticatedStateTree::build(vec![]);
    let addr = Address::from_bytes([0x10; 32]);
    if empty.prove(&addr).is_some() {
        return Err("zk.light an empty tree proved an address".into());
    }
    let pocket = PocketState::new(Amount::from_bits(20), Amount::from_bits(100));
    let leaf = StateLeaf::of_pocket(addr, &pocket);
    if leaf.balance != pocket.balance || leaf.nonce != 0 {
        return Err("zk.light a pocket leaf did not copy the pocket".into());
    }
    let other = Address::from_bytes([0x20; 32]);
    let second = StateLeaf {
        address: other,
        balance: Amount::from_bits(1),
        nonce: 1,
        daily_limit: Amount::ZERO,
        daily_spent: Amount::ZERO,
        current_day: 0,
    };
    let kept_balance = Amount::from_bits(99);
    let dup = StateLeaf {
        balance: kept_balance,
        ..leaf
    };
    let tree = AuthenticatedStateTree::build(vec![second, dup, leaf]);
    if tree.root() == empty.root() {
        return Err("zk.light adding leaves left the empty root unchanged".into());
    }
    let (proved, proof) = tree
        .prove(&addr)
        .ok_or_else(|| "zk.light a present address had no proof".to_owned())?;
    if proved.balance != kept_balance || !proof.verify(&proved, &tree.root()) {
        return Err("zk.light a duplicate address was not collapsed, or its proof was refused".into());
    }
    let (proved_b, proof_b) = tree
        .prove(&other)
        .ok_or_else(|| "zk.light the second address had no proof".to_owned())?;
    if !proof_b.verify(&proved_b, &tree.root()) {
        return Err("zk.light the second leaf's proof was refused".into());
    }
    if proof.leaf_index == proof_b.leaf_index {
        return Err("zk.light two addresses shared a leaf index".into());
    }
    if tree.prove(&Address::from_bytes([0x30; 32])).is_some() {
        return Err("zk.light a missing address was proved".into());
    }
    if proof.verify(&proved, &empty.root()) || proof.verify(&proved_b, &tree.root()) {
        return Err("zk.light a proof verified under the wrong root or the wrong leaf".into());
    }
    let mut bad_sib = proof.clone();
    if let Some(sib) = bad_sib.siblings.first_mut() {
        sib.0[0] ^= 1;
    }
    if bad_sib.verify(&proved, &tree.root()) {
        return Err("zk.light a proof with a flipped sibling was accepted".into());
    }
    let wire = proof.to_bytes();
    if StateInclusionProof::from_bytes(&wire).as_ref() != Some(&proof) {
        return Err("zk.light an inclusion proof did not round-trip".into());
    }
    if StateInclusionProof::from_bytes(&[]).is_some()
        || StateInclusionProof::from_bytes(&wire[..wire.len() - 1]).is_some()
    {
        return Err("zk.light a short inclusion proof was accepted".into());
    }
    let mut deep = vec![0u8; 8 + 33 * 32];
    deep[4..8].copy_from_slice(&33u32.to_le_bytes());
    if StateInclusionProof::from_bytes(&deep).is_some() {
        return Err("zk.light an inclusion proof deeper than 32 was accepted".into());
    }
    let bare = StateInclusionProof {
        leaf_index: 0,
        siblings: vec![],
    };
    if !bare.verify(&proved, &proved.hash()) || bare.verify(&proved, &tree.root()) {
        return Err("zk.light an empty proof did not match the leaf hash alone".into());
    }

    let header = sample_header(tree.root(), Amount::from_bits(103));
    let header_bytes = header.to_bytes();
    if EpochStateHeader::from_bytes(&header_bytes) != Some(header.clone()) {
        return Err("zk.light a header did not round-trip".into());
    }
    if EpochStateHeader::from_bytes(&header_bytes[..header_bytes.len() - 1]).is_some()
        || EpochStateHeader::from_bytes(&[]).is_some()
    {
        return Err("zk.light a short header was accepted".into());
    }
    let mut other_header = header.clone();
    other_header.epoch = EpochId(1);
    if other_header.header_hash() == header.header_hash() {
        return Err("zk.light two headers hashed the same".into());
    }

    let signer = Keypair::from_seed(SignatureScheme::Ed25519, [0x91; 32]);
    let prev_supply = Amount::from_bits(100);
    let minted = Amount::from_bits(5);
    let burned = Amount::from_bits(2);
    let prev_seal = Hash32([0x77; 32]);
    if SuccinctEpochProof::prove_epoch_transition(
        &prev_seal,
        Amount::from_bits(u64::MAX),
        Scalar::from_u64(1),
        Amount::from_bits(1),
        Amount::ZERO,
        Scalar::from_u64(2),
        &header,
        &mut [(signer.address(), signer.clone())],
    )
    .is_some()
    {
        return Err("zk.light a transition that overflows the supply was produced".into());
    }
    if SuccinctEpochProof::prove_epoch_transition(
        &prev_seal,
        Amount::from_bits(1),
        Scalar::from_u64(1),
        Amount::ZERO,
        Amount::from_bits(2),
        Scalar::from_u64(2),
        &header,
        &mut [(signer.address(), signer.clone())],
    )
    .is_some()
    {
        return Err("zk.light a transition that burns more than the supply was produced".into());
    }
    let mut mismatch = header.clone();
    mismatch.circulating_supply = Amount::from_bits(1);
    if SuccinctEpochProof::prove_epoch_transition(
        &prev_seal,
        prev_supply,
        Scalar::from_u64(1),
        minted,
        burned,
        Scalar::from_u64(2),
        &mismatch,
        &mut [(signer.address(), signer.clone())],
    )
    .is_some()
    {
        return Err("zk.light a transition whose header supply disagrees was produced".into());
    }
    let proof = SuccinctEpochProof::prove_epoch_transition(
        &prev_seal,
        prev_supply,
        Scalar::from_u64(1),
        minted,
        burned,
        Scalar::from_u64(2),
        &header,
        &mut [(signer.address(), signer.clone())],
    )
    .ok_or_else(|| "zk.light a matching transition was not produced".to_owned())?;
    let directory = [(
        signer.address(),
        signer.public_key(),
        5u64,
    )];
    if !proof.verify_transition(&prev_seal, prev_supply, &header, &directory, 5) {
        return Err("zk.light a matching transition was refused".into());
    }
    if proof.verify_transition(&prev_seal, prev_supply, &header, &directory, 6) {
        return Err("zk.light a transition met a quorum heavier than its signer".into());
    }
    if !proof.verify_transition(&prev_seal, prev_supply, &header, &directory, 0) {
        return Err("zk.light a threshold of zero refused a valid transition".into());
    }
    if proof.verify_transition(&prev_seal, prev_supply, &header, &[], 1) {
        return Err("zk.light an empty committee met a threshold of one".into());
    }
    if proof.verify_transition(&Hash32([0x78; 32]), prev_supply, &header, &directory, 5) {
        return Err("zk.light a transition verified under a different previous seal".into());
    }
    if proof.verify_transition(&prev_seal, prev_supply, &mismatch, &directory, 5) {
        return Err("zk.light a transition verified under a disagreeing header".into());
    }
    let stranger = Keypair::from_seed(SignatureScheme::Ed25519, [0x92; 32]);
    let wrong_key = [(signer.address(), stranger.public_key(), 5u64)];
    if proof.verify_transition(&prev_seal, prev_supply, &header, &wrong_key, 1) {
        return Err("zk.light a transition verified under someone else's key".into());
    }
    let mut doubled = proof.clone();
    doubled.quorum_signatures.push(proof.quorum_signatures[0].clone());
    if doubled.verify_transition(&prev_seal, prev_supply, &header, &directory, 10) {
        return Err("zk.light a repeated signer was counted twice".into());
    }
    if !doubled.verify_transition(&prev_seal, prev_supply, &header, &directory, 5) {
        return Err("zk.light a repeated signer made a valid quorum fail".into());
    }
    let proof_bytes = proof.to_bytes();
    if SuccinctEpochProof::from_bytes(&proof_bytes).as_ref() != Some(&proof) {
        return Err("zk.light a transition proof did not round-trip".into());
    }
    if SuccinctEpochProof::from_bytes(&[]).is_some()
        || SuccinctEpochProof::from_bytes(&proof_bytes[..proof_bytes.len() - 1]).is_some()
    {
        return Err("zk.light a short transition proof was accepted".into());
    }
    let mut too_many = proof_bytes[..180].to_vec();
    too_many[176..180].copy_from_slice(&1025u32.to_le_bytes());
    if SuccinctEpochProof::from_bytes(&too_many).is_some() {
        return Err("zk.light a transition with more than 1024 signers was accepted".into());
    }
    let mut bad_s = proof_bytes.clone();
    for b in &mut bad_s[144..176] {
        *b = 0xff;
    }
    if SuccinctEpochProof::from_bytes(&bad_s).is_some() {
        return Err("zk.light a transition with a non-canonical response was accepted".into());
    }
    let mut bad_point = proof.clone();
    bad_point.schnorr_nonce_pt = [0xff; 32];
    if bad_point.verify_transition(&prev_seal, prev_supply, &header, &directory, 5) {
        return Err("zk.light a transition with a non-point nonce was accepted".into());
    }
    Ok("zk.light tree=accept missing=none epoch=accept quorum=gated".into())
}

fn sample_header(root: Hash32, supply: Amount) -> EpochStateHeader {
    EpochStateHeader {
        epoch: EpochId(0),
        prev_header_hash: Hash32([0x01; 32]),
        prev_state_root: Hash32([0x02; 32]),
        new_state_root: root,
        shard_roots_merkle: Hash32([0x03; 32]),
        circulating_supply: supply,
        total_burned: Amount::from_bits(2),
        verified_tx_count: 1,
        next_committee_root: Hash32([0x04; 32]),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
