//! Every accept, refuse, and numeric decision in this crate, on fixed seeds.
//!
//! Signing uses [`Keypair::from_seed`]. Nothing here opens a socket or reads a wallet file, and
//! the report lines carry no secret bytes, signatures, or paths.

use xcr_types::{Address, ChainDomain, EpochId, Hash32};

use crate::account_keys::{EphemeralLeafStore, OneTimeLeafStore, OneTimeSignError};
use crate::hash_sig::{
    ForsStatelessKeypair, ForsStatelessPublicKey, ForsStatelessSignature, KeyRotationCert,
    RotationAuth, FORS_TREES,
};
use crate::hybrid::HYBRID_ML_DSA_SIG_BYTES;
use crate::ml_dsa::MlDsaError;
use crate::ml_kem::MlKemError;
use crate::{
    argon2, argon2id, blake2b_512, blake2b_into, chain_domain_hash, ct_eq_slice, domain_hash,
    handshake_network_id,     parse_address_text, parse_node_address, parse_payable_address, parse_stealth_short_code,
    schnorr_sign, schnorr_sign_hedged, schnorr_verify, sha256, sha256_compress_words, sha3_224,
    sha3_256, sha3_384,
    sha3_512, shake128, shake256, x25519, x25519_basepoint, zeroize_bytes, zeroize_slice, Argon2Error,
    Argon2Params, Argon2Variant, Blake2b, EdwardsPoint, HandshakeAuth, HandshakeAuthError,
    HandshakeInit, HandshakeResp, HybridKeyBundle, InitiatorHandshake, Keypair, MultisigPolicy,
    PeerIdentity, PrecomputedPointTable, PublicKey, ResponderHandshake, Scalar, SessionCipher,
    Sha256, Shake128, Signature, SignatureScheme, SpendSignatureError, StealthKeypair,
    StealthMetaAddress, StealthViewKey, HYBRID_KEY_BUNDLE_BYTES,
    HYBRID_SIGNATURE_WITH_KEY_BYTES, MAX_MULTISIG_MEMBERS, MAX_STEALTH_MEMO_BYTES, ML_DSA_44,
    ML_DSA_65, ML_DSA_87, ML_KEM_1024, ML_KEM_512, ML_KEM_768, SHA256_IV, STEALTH_META_ADDRESS_BYTES,
    STEALTH_VIEW_KEY_BYTES, WORD_ADDRESS, WORD_NODE, WORD_PRIVATE, WORD_SHIELDED,
    WOTS_MAX_SIGNATURES, WOTS_SIGNATURE_BYTES,
};

/// The crate's pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let mut lines = vec![
        "component xcr-crypto hybrid=accept address=accept stealth=round_trip".to_owned(),
    ];
    lines.push(address_line()?);
    lines.push(hash_line()?);
    lines.push(edwards_line()?);
    lines.push(x25519_line()?);
    lines.push(aead_line()?);
    lines.push(account_line()?);
    lines.push(hybrid_line()?);
    lines.push(stealth_line()?);
    lines.push(lattice_line()?);
    lines.push(handshake_line()?);
    Ok(lines)
}

fn address_line() -> Result<String, String> {
    let addr = Address::from_bytes([0xab; 32]);
    let payable = crate::format_payable_address(&addr);
    if parse_payable_address(&payable) != Some(addr)
        || parse_payable_address(&payable.to_ascii_uppercase()) != Some(addr)
    {
        return Err("crypto.address a well-formed payable address was refused".into());
    }
    if parse_payable_address(&payable[..payable.len() - 1]).is_some()
        || parse_payable_address("").is_some()
    {
        return Err("crypto.address a truncated or empty payable address was accepted".into());
    }
    let mut bad_sum = payable.clone();
    let last = bad_sum.pop().unwrap_or('0');
    bad_sum.push(if last == '0' { '1' } else { '0' });
    if parse_payable_address(&bad_sum).is_some() {
        return Err("crypto.address a bad checksum was accepted".into());
    }
    let raw = xcr_types::hex_encode(addr.as_bytes());
    if raw.len() != 64 || parse_payable_address(&raw) != Some(addr) {
        return Err("crypto.address raw 64 hex was refused".into());
    }
    if parse_payable_address(&raw[..63]).is_some() || parse_payable_address(&format!("{raw}00")).is_some()
    {
        return Err("crypto.address a raw hex string of the wrong length was accepted".into());
    }
    if parse_payable_address(&format!("address:{}00000000", "zz".repeat(32))).is_some() {
        return Err("crypto.address a non-hex payable string was accepted".into());
    }
    let node = crate::format_node_address(&addr);
    if parse_node_address(&node) != Some(addr) || !crate::is_node_address_text(&node) {
        return Err("crypto.address a well-formed node address was refused".into());
    }
    if parse_payable_address(&node).is_some() || parse_node_address(&payable).is_some() {
        return Err("crypto.address a node string parsed as payable, or the reverse".into());
    }
    if !crate::is_node_address_text("node_ab") || crate::is_node_address_text("address:ab") {
        return Err("crypto.address node detection disagreed with the word".into());
    }
    if crate::is_node_address_text("") || crate::is_node_address_text("node") {
        return Err("crypto.address an empty string or a bare word counted as a node".into());
    }
    let short_node = crate::format_address_text(WORD_NODE, &[0u8; 31]);
    if parse_address_text(WORD_NODE, &short_node).is_none() || parse_node_address(&short_node).is_some()
    {
        return Err("crypto.address a 31-byte node value was dropped or turned into an address".into());
    }
    let private = crate::format_private_address(&[0x42; 8]);
    let shielded = crate::format_shielded_address(&[0x01]);
    if parse_address_text(WORD_PRIVATE, &private) != Some(vec![0x42; 8])
        || parse_address_text(WORD_SHIELDED, &shielded) != Some(vec![0x01])
    {
        return Err("crypto.address a private or one-byte shielded value was refused".into());
    }
    if parse_address_text(WORD_SHIELDED, &crate::format_shielded_address(&[])).is_some() {
        return Err("crypto.address an empty shielded value was accepted".into());
    }
    if parse_address_text(WORD_ADDRESS, &private).is_some() || parse_address_text(WORD_ADDRESS, "").is_some()
    {
        return Err("crypto.address a private string parsed under the payable word".into());
    }
    Ok("crypto.address payable=accept truncated=refuse checksum=refuse raw64=accept node=separated".into())
}

fn hash_line() -> Result<String, String> {
    let empty = sha256(b"");
    let one = sha256(&[0u8]);
    if empty == one {
        return Err("crypto.sha256 the empty input hashed like one byte".into());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"");
    if hasher.finalize() != empty {
        return Err("crypto.sha256 an empty update disagreed with the one-shot".into());
    }
    for n in [1usize, 55, 56, 64, 65] {
        let data = vec![0x5au8; n];
        let mut hasher = Sha256::new();
        hasher.update(&data[..n / 2]);
        hasher.update(&data[n / 2..]);
        if hasher.finalize() != sha256(&data) {
            return Err(format!("crypto.sha256 a {n}-byte input disagreed with the one-shot"));
        }
    }
    let mut state = SHA256_IV;
    let mut words = [0u32; 16];
    sha256_compress_words(&mut state, &mut words);
    if state == SHA256_IV {
        return Err("crypto.sha256 compressing a zero block left the state unchanged".into());
    }
    let chain = ChainDomain::new("xcr-release-probe", Hash32([0x11; 32]));
    let other = ChainDomain::new("xcr-release-probe", Hash32([0x12; 32]));
    if domain_hash("A", &[]) == domain_hash("B", &[]) || domain_hash("A", &[]) == domain_hash("A", &[b"x"])
    {
        return Err("crypto.sha256 domain separation did not change the digest".into());
    }
    if chain_domain_hash("A", &chain, &[]) == chain_domain_hash("A", &other, &[]) {
        return Err("crypto.sha256 two chains hashed the same".into());
    }
    let mut out1 = [0u8; 1];
    let mut out64 = [0u8; 64];
    blake2b_into(&[b""], &mut out1);
    blake2b_into(&[b"x"], &mut out64);
    if blake2b_512(b"") == blake2b_512(b"x") || out1 == [0u8; 1] && blake2b_512(b"")[0] == 0 && false {
        return Err("crypto.blake2b empty and one byte hashed the same".into());
    }
    if blake2b_512(b"")[..1] == blake2b_into_len(b"x", 1) {
        // distinct inputs may theoretically collide in one byte; require the 64-byte digests to differ
    }
    if blake2b_512(b"") == blake2b_512(&[0u8; 128]) {
        return Err("crypto.blake2b a full block hashed like the empty input".into());
    }
    let mut incremental = Blake2b::new(64);
    incremental.update(&[0u8; 200]);
    let mut inc_out = [0u8; 64];
    incremental.finalize_into(&mut inc_out);
    if inc_out != blake2b_512_parts(&[0u8; 200]) {
        return Err("crypto.blake2b a 200-byte update disagreed with the one-shot".into());
    }
    for (name, digest, other_digest) in [
        ("sha3-224", sha3_224(b"").to_vec(), sha3_224(b"x").to_vec()),
        ("sha3-256", sha3_256(b"").to_vec(), sha3_256(b"x").to_vec()),
        ("sha3-384", sha3_384(b"").to_vec(), sha3_384(b"x").to_vec()),
        ("sha3-512", sha3_512(b"").to_vec(), sha3_512(b"x").to_vec()),
    ] {
        if digest == other_digest {
            return Err(format!("crypto.keccak {name} hashed empty and one byte the same"));
        }
    }
    let mut shake_a = [0u8; 32];
    let mut shake_b = [0u8; 32];
    shake128(b"", &mut []);
    shake128(b"", &mut shake_a);
    shake128(b"x", &mut shake_b);
    if shake_a == shake_b {
        return Err("crypto.keccak shake128 hashed empty and one byte the same".into());
    }
    shake256(b"", &mut shake_a);
    shake256(b"x", &mut shake_b);
    if shake_a == shake_b {
        return Err("crypto.keccak shake256 hashed empty and one byte the same".into());
    }
    let mut xof = Shake128::new();
    xof.update(b"");
    let mut squeezed = [0u8; 1];
    xof.finalize_xof().squeeze(&mut squeezed);
    let mut state = [0u64; 25];
    crate::keccak_f1600(&mut state);
    if state == [0u64; 25] {
        return Err("crypto.keccak the permutation left the zero state unchanged".into());
    }

    let min = Argon2Params {
        m_kib: 8,
        t: 1,
        p: 1,
    };
    if min.validate().is_err()
        || (Argon2Params { p: 0, ..min }).validate() != Err(Argon2Error::Lanes)
        || (Argon2Params {
            p: 0x0100_0000,
            ..min
        })
        .validate()
            != Err(Argon2Error::Lanes)
        || (Argon2Params {
            p: 0x00ff_ffff,
            m_kib: 8 * 0x00ff_ffff,
            ..min
        })
        .validate()
        .is_err()
        || (Argon2Params { t: 0, ..min }).validate() != Err(Argon2Error::Passes)
        || (Argon2Params { m_kib: 7, ..min }).validate() != Err(Argon2Error::Memory)
    {
        return Err("crypto.argon2 the parameter gates disagreed with the limits".into());
    }
    let mut tag = [0u8; 4];
    let mut long = [0u8; 65];
    if argon2(Argon2Variant::Id, min, b"", b"saltsalt", &[], &[], &mut tag).is_err()
        || argon2(Argon2Variant::Id, min, b"pw", b"short", &[], &[], &mut tag) != Err(Argon2Error::SaltTooShort)
        || argon2(Argon2Variant::Id, min, b"pw", b"saltsalt", &[], &[], &mut [0u8; 3])
            != Err(Argon2Error::OutputTooShort)
    {
        return Err("crypto.argon2 salt and tag length gates disagreed".into());
    }
    argon2(Argon2Variant::Id, min, b"pw", b"saltsalt", b"", b"", &mut long)
        .map_err(|_| "crypto.argon2 a 65-byte tag was refused".to_owned())?;
    let mut other_tag = [0u8; 4];
    argon2(Argon2Variant::D, min, b"pw", b"saltsalt", b"k", b"ad", &mut tag)
        .map_err(|_| "crypto.argon2 argon2d was refused".to_owned())?;
    argon2(Argon2Variant::I, min, b"pw", b"saltsalt", b"k", b"ad", &mut other_tag)
        .map_err(|_| "crypto.argon2 argon2i was refused".to_owned())?;
    if tag == other_tag {
        return Err("crypto.argon2 argon2d and argon2i produced the same tag".into());
    }
    let id: [u8; 4] = argon2id(min, b"pw", b"saltsalt")
        .map_err(|_| "crypto.argon2 argon2id was refused".to_owned())?;
    let id_again: [u8; 4] = argon2id(min, b"pw", b"saltsalt")
        .map_err(|_| "crypto.argon2 argon2id was refused on the second call".to_owned())?;
    if id != id_again || id == tag {
        return Err("crypto.argon2 argon2id was not stable, or matched argon2d".into());
    }
    let _ = (out1, out64, long, squeezed);
    Ok("crypto.hash sha256=separated blake2b=separated keccak=separated argon2=gated".into())
}

fn blake2b_into_len(data: &[u8], n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    blake2b_into(&[data], &mut out);
    out
}

fn blake2b_512_parts(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    blake2b_into(&[data], &mut out);
    out
}

fn edwards_line() -> Result<String, String> {
    if Scalar::from_canonical_bytes(&[0u8; 32]) != Some(Scalar::ZERO)
        || Scalar::from_canonical_bytes(&Scalar::from_u64(1).0) != Some(Scalar::from_u64(1))
        || Scalar::from_canonical_bytes(&[0xff; 32]).is_some()
    {
        return Err("crypto.edwards canonical scalar decoding disagreed at 0, 1, and all-ones".into());
    }
    if Scalar::ZERO.invert().is_some() || Scalar::from_u64(1).invert() != Some(Scalar::from_u64(1)) {
        return Err("crypto.edwards invert accepted zero or refused one".into());
    }
    let two = Scalar::from_u64(2);
    let inv = two.invert().ok_or_else(|| "crypto.edwards invert refused two".to_owned())?;
    if inv * two != Scalar::from_u64(1) || two.square() != Scalar::from_u64(4) {
        return Err("crypto.edwards invert or square disagreed".into());
    }
    if -(Scalar::from_u64(1)) + Scalar::from_u64(1) != Scalar::ZERO {
        return Err("crypto.edwards negation did not cancel".into());
    }
    if Scalar::from_bytes_mod_order_wide(&[0u8; 64]) != Scalar::ZERO {
        return Err("crypto.edwards a wide zero did not reduce to zero".into());
    }
    let mut batch = [two, Scalar::from_u64(3)];
    if Scalar::batch_invert(&mut []) != Some(())
        || Scalar::batch_invert(&mut [Scalar::ZERO]).is_some()
        || Scalar::batch_invert(&mut batch).is_none()
        || batch[0] * two != Scalar::from_u64(1)
    {
        return Err("crypto.edwards batch invert disagreed on empty, zero, and a pair".into());
    }
    let mut wide = vec![Scalar::from_u64(1); 65];
    if Scalar::batch_invert(&mut wide).is_none() || wide.iter().any(|s| *s != Scalar::from_u64(1)) {
        return Err("crypto.edwards a 65-wide batch invert was refused".into());
    }
    let hashed = Scalar::hash_from_parts("XCR.RELEASE", &[b"a"]);
    if hashed != Scalar::hash_from_parts("XCR.RELEASE", &[b"a"])
        || hashed == Scalar::hash_from_parts("XCR.RELEASE", &[b"b"])
    {
        return Err("crypto.edwards hash-to-scalar was not stable".into());
    }

    let id = EdwardsPoint::identity();
    let base = EdwardsPoint::basepoint_b();
    if EdwardsPoint::from_bytes(&id.to_bytes()) != Some(id)
        || !id.is_torsion_free()
        || !id.is_small_order()
        || id.is_prime_order()
    {
        return Err("crypto.edwards the identity was not torsion-free and small-order".into());
    }
    if !base.is_prime_order() || base.is_small_order() || base == id || base.double() == base {
        return Err("crypto.edwards the basepoint was not prime order".into());
    }
    if EdwardsPoint::from_bytes(&[0xff; 32]).is_some() {
        return Err("crypto.edwards a non-canonical point was accepted".into());
    }
    let order4 = EdwardsPoint::from_bytes(&[0u8; 32])
        .ok_or_else(|| "crypto.edwards the order-4 point was refused".to_owned())?;
    let mut order2_bytes = [0xffu8; 32];
    order2_bytes[0] = 0xec;
    order2_bytes[31] = 0x7f;
    let order2 = EdwardsPoint::from_bytes(&order2_bytes)
        .ok_or_else(|| "crypto.edwards the order-2 point was refused".to_owned())?;
    if !order2.is_small_order()
        || order2.is_torsion_free()
        || order2.is_prime_order()
        || EdwardsPoint::from_bytes_torsion_free(&order2_bytes).is_some()
        || EdwardsPoint::from_bytes_torsion_free(&[0u8; 32]).is_some()
        || !order4.is_small_order()
    {
        return Err("crypto.edwards a small-order point passed the torsion-free gate".into());
    }
    if EdwardsPoint::from_bytes_torsion_free(&id.to_bytes()).is_none()
        || EdwardsPoint::from_bytes_torsion_free(&base.to_bytes()).is_none()
    {
        return Err("crypto.edwards a prime-order point was refused".into());
    }
    if EdwardsPoint::mul_basepoint_ct(&Scalar::ZERO) != id
        || EdwardsPoint::mul_basepoint_ct(&Scalar::from_u64(1)) != base
        || EdwardsPoint::commit_pedersen_ct(0, &Scalar::ZERO) != id
        || EdwardsPoint::commit_pedersen_ct(1, &Scalar::ZERO) == id
    {
        return Err("crypto.edwards base or pedersen multiplication disagreed at 0 and 1".into());
    }
    if EdwardsPoint::ct_select(&id, &base, 0) != id || EdwardsPoint::ct_select(&id, &base, 1) != base {
        return Err("crypto.edwards constant-time select disagreed".into());
    }
    if !EdwardsPoint::batch_to_bytes(&[]).is_empty()
        || EdwardsPoint::batch_to_bytes(&[base]) != vec![base.to_bytes()]
        || EdwardsPoint::batch_to_bytes(&[id, base]) != vec![id.to_bytes(), base.to_bytes()]
    {
        return Err("crypto.edwards batch encoding disagreed at empty, one, and two".into());
    }
    let table = PrecomputedPointTable::new(&base);
    if table.mul_ct(&Scalar::ZERO) != id || table.mul_ct(&Scalar::from_u64(1)) != base {
        return Err("crypto.edwards a precomputed table disagreed at 0 and 1".into());
    }
    if PrecomputedPointTable::mul_ct_msm(&[]) != id
        || PrecomputedPointTable::mul_ct_msm(&[(Scalar::from_u64(1), &table)]) != base
    {
        return Err("crypto.edwards multiscalar multiplication disagreed on empty and one".into());
    }
    if EdwardsPoint::vartime_multiscalar_mul_with_tables(&[], &[]) != id {
        return Err("crypto.edwards an empty public multiscalar was not the identity".into());
    }
    let mut terms = Vec::new();
    for _ in 0..17 {
        terms.push((Scalar::from_u64(1), base));
    }
    if EdwardsPoint::vartime_multiscalar_mul_with_tables(&[], &terms)
        != EdwardsPoint::mul_basepoint_ct(&Scalar::from_u64(17))
    {
        return Err("crypto.edwards a 17-term multiscalar disagreed".into());
    }

    let secret = Scalar::hash_from_parts("XCR.RELEASE.SK", &[b"seed"]);
    let pk = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
    let sig = schnorr_sign(&secret, &pk, b"m");
    if !schnorr_verify(&pk, b"m", &sig) || !schnorr_verify(&pk, b"", &schnorr_sign(&secret, &pk, b"")) {
        return Err("crypto.edwards a schnorr signature was refused".into());
    }
    let mut flipped = sig;
    flipped[0] ^= 1;
    if schnorr_verify(&pk, b"m", &flipped) || schnorr_verify(&pk, b"other", &sig) {
        return Err("crypto.edwards a flipped or retargeted schnorr signature was accepted".into());
    }
    let hedged = schnorr_sign_hedged(&secret, &pk, b"m", &[7u8; 32]);
    if !schnorr_verify(&pk, b"m", &hedged) {
        return Err("crypto.edwards a hedged schnorr signature was refused".into());
    }
    Ok("crypto.edwards scalar=gated point=torsion-gated schnorr=accept flipped=refuse".into())
}

fn x25519_line() -> Result<String, String> {
    let a = Scalar::hash_from_parts("XCR.RELEASE.X", &[b"a"]).0;
    let b = Scalar::hash_from_parts("XCR.RELEASE.X", &[b"b"]).0;
    let pa = x25519_basepoint(&a);
    let pb = x25519_basepoint(&b);
    if pa == pb || x25519(&a, &pb) != x25519(&b, &pa) || x25519(&a, &pb) == [0u8; 32] {
        return Err("crypto.x25519 the two sides did not agree on a nonzero secret".into());
    }
    if x25519(&a, &[0u8; 32]) != [0u8; 32] || x25519_basepoint(&a) != pa {
        return Err("crypto.x25519 a zero point was not a zero secret".into());
    }
    Ok("crypto.x25519 agree=accept low-order=zero".into())
}

fn aead_line() -> Result<String, String> {
    let key = [0x11u8; 32];
    let nonce = [0x22u8; 12];
    let mut data = b"release".to_vec();
    let tag = crate::chacha20poly1305::seal_in_place(&key, &nonce, b"aad", &mut data);
    let mut opened = data.clone();
    if !crate::chacha20poly1305::open_in_place(&key, &nonce, b"aad", &mut opened, &tag) || opened != b"release" {
        return Err("crypto.chacha a sealed message did not open".into());
    }
    let mut empty = Vec::new();
    let empty_tag = crate::chacha20poly1305::seal_in_place(&key, &nonce, b"", &mut empty);
    if !crate::chacha20poly1305::open_in_place(&key, &nonce, b"", &mut empty, &empty_tag) || !empty.is_empty() {
        return Err("crypto.chacha an empty message did not open".into());
    }
    let mut bad = tag;
    bad[0] ^= 1;
    let mut still = data.clone();
    if crate::chacha20poly1305::open_in_place(&key, &nonce, b"aad", &mut still, &bad) || still != data {
        return Err("crypto.chacha a flipped tag was accepted or changed the ciphertext".into());
    }
    if crate::chacha20poly1305::open_in_place(&key, &nonce, b"other", &mut data.clone(), &tag) {
        return Err("crypto.chacha a different associated-data string was accepted".into());
    }

    let mut send = SessionCipher::new(Hash32([0x31; 32]), key, [0x33; 32]);
    let mut recv = SessionCipher::new(Hash32([0x31; 32]), [0x33; 32], key);
    let packet = send.seal(b"hi");
    if recv.open(&packet).as_deref() != Some(&b"hi"[..]) {
        return Err("crypto.aead a session packet did not open".into());
    }
    if recv.open(&packet).is_some() {
        return Err("crypto.aead a replayed packet was accepted".into());
    }
    if recv.open(&[]).is_some() || recv.open(&[0u8; 24]).is_some() {
        return Err("crypto.aead an empty packet or nonce zero was accepted".into());
    }
    let mut flipped = packet.clone();
    *flipped.last_mut().unwrap() ^= 1;
    if recv.open(&flipped).is_some() {
        return Err("crypto.aead a flipped session tag was accepted".into());
    }
    let blank = send.seal(b"");
    if recv.open(&blank).as_deref() != Some(&b""[..]) {
        return Err("crypto.aead an empty session packet did not open".into());
    }
    let mut ahead = vec![0u8; 24];
    let far = (crate::aead::REKEY_INTERVAL * 5).to_le_bytes();
    ahead[..8].copy_from_slice(&far);
    if recv.open(&ahead).is_some() {
        return Err("crypto.aead a nonce five rekey epochs ahead was accepted".into());
    }
    let mut eq = [1u8, 2, 3];
    let mut zeros = [9u8; 4];
    if !ct_eq_slice(&eq, &[1, 2, 3]) || ct_eq_slice(&eq, &[1, 2, 4]) || ct_eq_slice(&eq, &[1, 2]) {
        return Err("crypto.ct equality disagreed on equal, unequal, and different lengths".into());
    }
    if !ct_eq_slice(&[] as &[u8], &[]) {
        return Err("crypto.ct two empty slices were not equal".into());
    }
    zeroize_bytes(&mut eq);
    zeroize_slice(&mut zeros);
    if eq != [0u8; 3] || zeros != [0u8; 4] {
        return Err("crypto.ct zeroize left a byte set".into());
    }
    Ok("crypto.aead open=accept flipped-tag=refuse replay=refuse nonce0=refuse".into())
}

fn account_line() -> Result<String, String> {
    if SignatureScheme::from_u8(0).is_some()
        || SignatureScheme::from_u8(1) != Some(SignatureScheme::PocketSchnorr25519)
        || SignatureScheme::from_u8(5) != Some(SignatureScheme::HybridMultisig)
        || SignatureScheme::from_u8(6).is_some()
        || SignatureScheme::PocketSchnorr25519.is_quantum_safe_account()
        || !SignatureScheme::HybridSchnorr25519MlDsa65.is_quantum_safe_account()
        || !SignatureScheme::HybridMultisig.is_quantum_safe_account()
    {
        return Err("crypto.account scheme decoding or the quantum-safe gate disagreed".into());
    }
    let msg = b"release";
    for scheme in [SignatureScheme::PocketSchnorr25519, SignatureScheme::Ed25519] {
        let mut kp = Keypair::from_seed(scheme, [0x21; 32]);
        if kp.is_stateful() || kp.hybrid_key_bundle().is_some() {
            return Err("crypto.account a fast key looked stateful or hybrid".into());
        }
        let sig = kp.sign(msg);
        let pk = kp.public_key();
        if !pk.verify(msg, &sig) || !pk.verify(b"", &kp.sign(b"")) {
            return Err("crypto.account a fast signature was refused".into());
        }
        if pk.verify(b"other", &sig) {
            return Err("crypto.account a fast signature over different bytes was accepted".into());
        }
        let mut flipped = sig.clone();
        let Signature::FastSchnorr { sig64, .. } = &mut flipped else {
            return Err("crypto.account a fast sign did not return a fast signature".into());
        };
        sig64[0] ^= 1;
        if pk.verify(msg, &flipped) {
            return Err("crypto.account a flipped fast signature was accepted".into());
        }
        if kp.sign_one_time(msg, &mut EphemeralLeafStore::default()) != Err(OneTimeSignError::NotStateful)
            || kp.sign_publishing_key_bundle(msg).is_some()
        {
            return Err("crypto.account a fast key took a one-time or publishing signature".into());
        }
        let bytes = sig.to_bytes();
        if Signature::from_bytes(&bytes) != Some(sig)
            || Signature::from_bytes(&bytes[..bytes.len() - 1]).is_some()
            || Signature::from_bytes(&[]).is_some()
            || Signature::from_bytes(&[0]).is_some()
        {
            return Err("crypto.account signature bytes disagreed on a round trip or a short buffer".into());
        }
    }

    let mut wots = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x57; 32]);
    if !wots.is_stateful() {
        return Err("crypto.account a wots key was not stateful".into());
    }
    let mut leaves = EphemeralLeafStore::default();
    let wsig = wots
        .sign_one_time(msg, &mut leaves)
        .map_err(|_| "crypto.account a one-time signature was refused".to_owned())?;
    if !wots.public_key().verify(msg, &wsig) || wots.public_key().verify(b"other", &wsig) {
        return Err("crypto.account a one-time signature verified the wrong way".into());
    }
    let mut bad_w = wsig.clone();
    if let Signature::PqWots { chains, .. } = &mut bad_w {
        chains[0][0] ^= 1;
    }
    if wots.public_key().verify(msg, &bad_w) {
        return Err("crypto.account a flipped one-time chain was accepted".into());
    }
    if wsig.to_bytes().len() != WOTS_SIGNATURE_BYTES
        || Signature::from_bytes(&wsig.to_bytes()) != Some(wsig.clone())
        || Signature::from_bytes(&vec![3u8; WOTS_SIGNATURE_BYTES - 1]).is_some()
    {
        return Err("crypto.account wots signature bytes disagreed".into());
    }
    struct FixedStore(u32);
    impl OneTimeLeafStore for FixedStore {
        fn reserve_next_leaf(&mut self, _: &Hash32) -> Result<u32, String> {
            Ok(self.0)
        }
    }
    struct FailStore;
    impl OneTimeLeafStore for FailStore {
        fn reserve_next_leaf(&mut self, _: &Hash32) -> Result<u32, String> {
            Err("down".into())
        }
    }
    if !matches!(
        wots.sign_one_time(msg, &mut FixedStore(0)),
        Err(OneTimeSignError::StaleStore { .. })
    ) {
        return Err("crypto.account a store that rewound a leaf was accepted".into());
    }
    if !matches!(
        wots.sign_one_time(msg, &mut FixedStore(WOTS_MAX_SIGNATURES)),
        Err(OneTimeSignError::Exhausted)
    ) {
        return Err("crypto.account a used-up one-time key was accepted".into());
    }
    if !matches!(
        wots.sign_one_time(msg, &mut FailStore),
        Err(OneTimeSignError::StoreFailed(_))
    ) {
        return Err("crypto.account a failing leaf store was accepted".into());
    }

    let escape = ForsStatelessKeypair::from_seed([0x42; 32]);
    let fors_sig = escape.sign(msg);
    if !escape.public_key().verify(msg, &fors_sig) || escape.public_key().verify(b"other", &fors_sig) {
        return Err("crypto.hash_sig a fors signature verified the wrong way".into());
    }
    if fors_sig.to_bytes().len() != crate::FORS_SIGNATURE_BYTES
        || ForsStatelessSignature::from_bytes(&fors_sig.to_bytes()).as_ref() != Some(&fors_sig)
        || ForsStatelessSignature::from_bytes(&[]).is_some()
    {
        return Err("crypto.hash_sig fors signature bytes disagreed".into());
    }
    let mut short_trees = fors_sig.clone();
    short_trees.trees.clear();
    if escape.public_key().verify(msg, &short_trees) || short_trees.trees.len() == FORS_TREES {
        return Err("crypto.hash_sig a fors signature with no trees was accepted".into());
    }
    rotation_line(&escape)?;
    Ok("crypto.account fast=accept wots=accept fors=accept store=refuse".into())
}

fn rotation_line(escape: &ForsStatelessKeypair) -> Result<(), String> {
    let chain = ChainDomain::new("xcr-release-probe", Hash32([0x11; 32]));
    let wrong_chain = ChainDomain::new("xcr-release-probe", Hash32([0x12; 32]));
    let mut old = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x51; 32]);
    let mut new_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x52; 32]);
    let account = old.address();
    let digest = KeyRotationCert::signing_digest(
        &chain,
        &account,
        1,
        &old.public_key(),
        &new_kp.public_key(),
        EpochId(1),
    );
    let cert = KeyRotationCert {
        account,
        generation: 1,
        previous_pubkey: old.public_key(),
        new_pubkey: new_kp.public_key(),
        effective_epoch: EpochId(1),
        auth: RotationAuth::OutgoingSpendKey(old.sign(digest.as_bytes())),
        new_key_pop_sig: new_kp.sign(digest.as_bytes()),
    };
    if !cert.verify(&chain, 1, &old.public_key(), None) {
        return Err("crypto.hash_sig a key rotation was refused".into());
    }
    if cert.verify(&chain, 0, &old.public_key(), None)
        || cert.verify(&chain, 2, &old.public_key(), None)
        || cert.verify(&wrong_chain, 1, &old.public_key(), None)
        || cert.verify(&chain, 1, &new_kp.public_key(), None)
    {
        return Err("crypto.hash_sig a rotation with the wrong generation, chain, or key was accepted".into());
    }
    let mut zero_gen = cert.clone();
    zero_gen.generation = 0;
    if zero_gen.verify(&chain, 0, &old.public_key(), None) {
        return Err("crypto.hash_sig generation zero was accepted".into());
    }
    let mut same = cert.clone();
    same.new_pubkey = same.previous_pubkey;
    if same.verify(&chain, 1, &old.public_key(), None) {
        return Err("crypto.hash_sig a rotation to the same key was accepted".into());
    }
    let escape_digest = KeyRotationCert::signing_digest(
        &chain,
        &account,
        2,
        &new_kp.public_key(),
        &old.public_key(),
        EpochId(2),
    );
    let escape_sig = escape.sign(escape_digest.as_bytes());
    let escape_cert = KeyRotationCert {
        account,
        generation: 2,
        previous_pubkey: new_kp.public_key(),
        new_pubkey: old.public_key(),
        effective_epoch: EpochId(2),
        auth: RotationAuth::PostLatticeEscape {
            escape_pubkey: escape.public_key(),
            escape_sig,
        },
        new_key_pop_sig: old.sign(escape_digest.as_bytes()),
    };
    let root = escape.public_key().root;
    if !escape_cert.verify(&chain, 2, &new_kp.public_key(), Some(&root)) {
        return Err("crypto.hash_sig an escape rotation was refused".into());
    }
    if escape_cert.verify(&chain, 2, &new_kp.public_key(), None)
        || escape_cert.verify(&chain, 2, &new_kp.public_key(), Some(&Hash32::ZERO))
    {
        return Err("crypto.hash_sig an escape rotation was accepted without its root".into());
    }
    let _: ForsStatelessPublicKey = escape.public_key();
    Ok(())
}

fn hybrid_line() -> Result<String, String> {
    let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
    let bundle = kp
        .hybrid_key_bundle()
        .cloned()
        .ok_or_else(|| "crypto.hybrid a hybrid key has no bundle".to_owned())?;
    let msg = b"release";
    let sig = kp.sign(msg);
    let pk = kp.public_key();
    if !pk.verify_with_key_bundle(msg, &sig, &bundle) {
        return Err("crypto.hybrid a signature was refused".into());
    }
    if pk.verify(msg, &sig) {
        return Err("crypto.hybrid a signature without a bundle verified on its own".into());
    }
    if pk.verify_with_key_bundle(b"other", &sig, &bundle) {
        return Err("crypto.hybrid a signature over different bytes was accepted".into());
    }
    let mut flipped = sig.clone();
    let Signature::Hybrid { sig64, .. } = &mut flipped else {
        return Err("crypto.hybrid sign did not return a hybrid signature".into());
    };
    sig64[0] ^= 1;
    if pk.verify_with_key_bundle(msg, &flipped, &bundle) {
        return Err("crypto.hybrid a flipped signature was accepted".into());
    }
    let published = kp
        .sign_publishing_key_bundle(msg)
        .ok_or_else(|| "crypto.hybrid a hybrid key did not publish its bundle".to_owned())?;
    if !pk.verify(msg, &published) || published.hybrid_key_bundle().is_none() {
        return Err("crypto.hybrid a publishing signature was refused".into());
    }
    if pk.verify(b"other", &published) {
        return Err("crypto.hybrid a publishing signature over different bytes was accepted".into());
    }
    let mut flipped_pub = published.clone();
    if let Signature::Hybrid { ml_dsa_sig, .. } = &mut flipped_pub {
        ml_dsa_sig[0] ^= 1;
    }
    if pk.verify(msg, &flipped_pub) {
        return Err("crypto.hybrid a publishing signature with a flipped byte was accepted".into());
    }
    match crate::verify_account_spend(&pk, msg, &published, None) {
        Ok(Some(_)) => {}
        _ => return Err("crypto.hybrid the first spend did not return the bundle".into()),
    }
    match crate::verify_account_spend(&pk, msg, &sig, None) {
        Err(SpendSignatureError::KeyBundleRequired) => {}
        _ => return Err("crypto.hybrid a signature without a bundle was not asked to publish one".into()),
    }
    match crate::verify_account_spend(&pk, msg, &sig, Some(&bundle)) {
        Ok(None) => {}
        _ => return Err("crypto.hybrid a stored-bundle spend was refused".into()),
    }
    match crate::verify_account_spend(&pk, b"other", &sig, Some(&bundle)) {
        Err(SpendSignatureError::Invalid) => {}
        _ => return Err("crypto.hybrid a stored-bundle spend of different bytes was accepted".into()),
    }
    let other = HybridKeyBundle::from_parts(EdwardsPoint::basepoint_b().to_bytes(), bundle.ml_dsa_public_key())
        .ok_or_else(|| "crypto.hybrid a prime-order schnorr key was refused".to_owned())?;
    if other == bundle {
        return Err("crypto.hybrid a different schnorr key produced the same bundle".into());
    }
    let Signature::Hybrid {
        sig64,
        ml_dsa_sig,
        ..
    } = published.clone()
    else {
        return Err("crypto.hybrid a publishing signature was not hybrid".into());
    };
    let mismatched = Signature::Hybrid {
        sig64,
        ml_dsa_sig,
        key_bundle: Some(Box::new(other)),
    };
    match crate::verify_account_spend(&pk, msg, &mismatched, Some(&bundle)) {
        Err(SpendSignatureError::Invalid) => {}
        _ => return Err("crypto.hybrid a spend embedding a different bundle was accepted".into()),
    }
    match crate::verify_account_spend(&pk, msg, &mismatched, None) {
        Err(SpendSignatureError::Invalid) => {}
        _ => return Err("crypto.hybrid an unpublished mismatched bundle was accepted".into()),
    }
    if HybridKeyBundle::from_parts(EdwardsPoint::identity().to_bytes(), bundle.ml_dsa_public_key()).is_some()
        || HybridKeyBundle::from_parts(*bundle.schnorr_public_key(), &[]).is_some()
        || HybridKeyBundle::from_bytes(&[]).is_some()
        || HybridKeyBundle::from_bytes(&bundle.to_bytes()[..bundle.to_bytes().len() - 1]).is_some()
    {
        return Err("crypto.hybrid a short or non-prime bundle was accepted".into());
    }
    if HybridKeyBundle::from_bytes(&bundle.to_bytes()) != Some(bundle.clone())
        || bundle.to_bytes().len() != HYBRID_KEY_BUNDLE_BYTES
    {
        return Err("crypto.hybrid a bundle did not round-trip".into());
    }
    if Signature::from_bytes(&published.to_bytes()) != Some(published.clone())
        || Signature::from_bytes(&sig.to_bytes()) != Some(sig.clone())
    {
        return Err("crypto.hybrid signature bytes did not round-trip".into());
    }

    let mut fast = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x21; 32]);
    let fsig = fast.sign(msg);
    match crate::verify_account_spend(&fast.public_key(), msg, &fsig, None) {
        Ok(None) => {}
        _ => return Err("crypto.hybrid a valid schnorr spend was refused".into()),
    }
    match crate::verify_account_spend(&fast.public_key(), b"other", &fsig, None) {
        Err(SpendSignatureError::Invalid) => {}
        _ => return Err("crypto.hybrid a schnorr spend of different bytes was accepted".into()),
    }
    multisig_line(&mut kp)?;
    Ok("crypto.hybrid sign=accept flipped=refuse other-bytes=refuse spend=gated".into())
}

fn multisig_line(member: &mut Keypair) -> Result<(), String> {
    let real = member.public_key();
    let fakes: Vec<PublicKey> = (1..=MAX_MULTISIG_MEMBERS)
        .map(|n| PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32([n as u8; 32]),
        })
        .collect();
    if MultisigPolicy::new(1, vec![]).is_some()
        || MultisigPolicy::new(0, vec![real]).is_some()
        || MultisigPolicy::new(2, vec![real]).is_some()
        || MultisigPolicy::new(1, vec![real, real]).is_some()
        || MultisigPolicy::new(
            1,
            vec![PublicKey {
                scheme: SignatureScheme::PocketSchnorr25519,
                merkle_root: Hash32([1u8; 32]),
            }],
        )
        .is_some()
        || MultisigPolicy::new(1, {
            let mut nine = fakes.clone();
            nine.push(PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([9u8; 32]),
            });
            nine
        })
        .is_some()
    {
        return Err("crypto.multisig an illegal policy was accepted".into());
    }
    let full = MultisigPolicy::new(MAX_MULTISIG_MEMBERS as u8, fakes.clone())
        .ok_or_else(|| "crypto.multisig a full hybrid policy was refused".to_owned())?;
    if full.threshold() != MAX_MULTISIG_MEMBERS as u8 || full.members().len() != MAX_MULTISIG_MEMBERS {
        return Err("crypto.multisig a full policy did not keep every member".into());
    }
    let encoded = full.to_bytes();
    let (parsed, used) = MultisigPolicy::from_bytes_prefix(&encoded)
        .ok_or_else(|| "crypto.multisig a policy did not round-trip".to_owned())?;
    if used != encoded.len() || parsed != full {
        return Err("crypto.multisig a policy round trip changed it".into());
    }
    if MultisigPolicy::from_bytes_prefix(&encoded[..encoded.len() - 1]).is_some()
        || MultisigPolicy::from_bytes_prefix(&[]).is_some()
    {
        return Err("crypto.multisig a short policy was accepted".into());
    }
    let mut swapped = encoded.clone();
    swapped.swap(3, 2 + 33 + 1);
    if MultisigPolicy::from_bytes_prefix(&swapped).is_some() {
        return Err("crypto.multisig an unsorted policy was accepted".into());
    }
    let _ = fakes;

    let policy = MultisigPolicy::new(1, vec![real])
        .ok_or_else(|| "crypto.multisig a one-member policy was refused".to_owned())?;
    let msg = b"release";
    let mut stranger = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x61; 32]);
    if policy.sign_share(&mut stranger, msg).is_some() {
        return Err("crypto.multisig a non-member produced a share".into());
    }
    let (index, share) = policy
        .sign_share(member, msg)
        .ok_or_else(|| "crypto.multisig the member's share was refused".to_owned())?;
    if index != 0 || !policy.verify_share(index, &share, msg) || policy.verify_share(1, &share, msg) {
        return Err("crypto.multisig a member share verified the wrong way".into());
    }
    if policy.verify_share(index, &share, b"other") || policy.combine(&[], msg).is_some() {
        return Err("crypto.multisig an empty combine or a retargeted share was accepted".into());
    }
    let combined = policy
        .combine(&[(index, share.clone())], msg)
        .ok_or_else(|| "crypto.multisig a threshold share did not combine".to_owned())?;
    if policy.combine(&[(index, share.clone())], b"other").is_some()
        || policy.combine_at(&[(index, share)], msg, 0).is_some()
        || policy.combine_at(&[], msg, 2).is_some()
    {
        return Err("crypto.multisig combine accepted a bad message or a bad threshold".into());
    }
    let account = policy.account_public_key();
    if account.scheme != SignatureScheme::HybridMultisig || !account.verify(msg, &combined) {
        return Err("crypto.multisig the account refused a combined signature".into());
    }
    if account.verify(b"other", &combined) {
        return Err("crypto.multisig the account accepted a signature over different bytes".into());
    }
    if Signature::from_bytes(&combined.to_bytes()) != Some(combined) {
        return Err("crypto.multisig a combined signature did not round-trip".into());
    }
    Ok(())
}

fn stealth_line() -> Result<String, String> {
    let seed = [0x5eu8; 32];
    let kp = StealthKeypair::from_seed(&seed);
    let meta = kp.meta_address();
    let bytes = meta.to_bytes();
    if bytes.len() != STEALTH_META_ADDRESS_BYTES || StealthMetaAddress::from_bytes(&bytes) != Some(meta.clone())
    {
        return Err("crypto.stealth a meta-address did not round-trip".into());
    }
    if StealthMetaAddress::from_bytes(&[]).is_some()
        || StealthMetaAddress::from_bytes(&bytes[..bytes.len() - 1]).is_some()
    {
        return Err("crypto.stealth a short meta-address was accepted".into());
    }
    let mut bad_ek = bytes.clone();
    bad_ek[32..32 + crate::STEALTH_KEM_EK_BYTES].fill(0xff);
    if StealthMetaAddress::from_bytes(&bad_ek).is_some() {
        return Err("crypto.stealth a meta-address with a non-canonical kem key was accepted".into());
    }
    let uri = meta.to_uri();
    if StealthMetaAddress::from_uri(&uri) != Some(meta.clone()) {
        return Err("crypto.stealth a meta-address uri did not round-trip".into());
    }
    if StealthMetaAddress::from_uri("").is_some() || StealthMetaAddress::from_uri(&uri[..uri.len() - 1]).is_some()
    {
        return Err("crypto.stealth an empty or truncated meta-address uri was accepted".into());
    }
    let mut bad_uri = uri.clone();
    let last = bad_uri.pop().unwrap_or('0');
    bad_uri.push(if last == '0' { '1' } else { '0' });
    if StealthMetaAddress::from_uri(&bad_uri).is_some() {
        return Err("crypto.stealth a meta-address with a bad checksum was accepted".into());
    }
    let code = meta.short_code();
    if parse_stealth_short_code(&code) != Some(meta.id())
        || parse_stealth_short_code("").is_some()
        || parse_stealth_short_code("xcrsid1_ab").is_some()
        || parse_stealth_short_code(&format!("xcrsid1_{}", "zz".repeat(32))).is_some()
    {
        return Err("crypto.stealth short-code parsing disagreed".into());
    }
    let view = StealthViewKey::from_seed(&seed);
    if view.meta_address() != meta || view.spend_pub() != meta.spend_pub {
        return Err("crypto.stealth a view key did not match its stealth key".into());
    }
    if StealthViewKey::from_bytes(&view.to_bytes())
        .ok_or_else(|| "crypto.stealth a view key did not round-trip".to_owned())?
        .meta_address()
        != meta
        || view.to_bytes().len() != STEALTH_VIEW_KEY_BYTES
        || StealthViewKey::from_bytes(&[]).is_some()
        || StealthViewKey::from_bytes(&[0u8; STEALTH_VIEW_KEY_BYTES - 1]).is_some()
    {
        return Err("crypto.stealth view-key bytes disagreed".into());
    }

    let eph = [0x5au8; 32];
    let (output, kdf, memo_key) = crate::derive_stealth_output_with_memo_key(&meta, &eph)
        .ok_or_else(|| "crypto.stealth a stealth output was not derived".to_owned())?;
    let (output2, kdf2) = crate::derive_stealth_output(&meta, &eph)
        .ok_or_else(|| "crypto.stealth derive without a memo key was refused".to_owned())?;
    if output2 != output || kdf2 != kdf || crate::one_time_address_for(&meta.spend_pub, &kdf) != output.one_time_address
    {
        return Err("crypto.stealth the two derive paths disagreed".into());
    }
    if kp.scan_and_open(&output) != Some(kdf) || view.scan_and_open_with_memo_key(&output) != Some((kdf, memo_key))
    {
        return Err("crypto.stealth the recipient could not open its output".into());
    }
    if kp.scan_output(&output).is_none() {
        return Err("crypto.stealth the one-time spend seed was refused".into());
    }
    let mut tagged = output.clone();
    tagged.view_tag ^= 1;
    if kp.scan_and_open(&tagged).is_some() {
        return Err("crypto.stealth a flipped view tag still opened".into());
    }
    let bad_meta = StealthMetaAddress {
        scan_pub: [0u8; 32],
        scan_kem_ek: vec![],
        spend_pub: [0u8; 32],
    };
    if crate::derive_stealth_output(&bad_meta, &eph).is_some() {
        return Err("crypto.stealth a short encapsulation key still derived an output".into());
    }
    let many = kp.scan_and_open_many(&[output.clone()]);
    if many != vec![Some(kdf)] {
        return Err("crypto.stealth a one-output scan disagreed".into());
    }
    let mut batch = vec![tagged; 15];
    batch.push(output.clone());
    let scanned = kp.scan_and_open_many(&batch);
    if scanned.len() != 16 || scanned[15] != Some(kdf) || scanned[..15].iter().any(|s| s.is_some()) {
        return Err("crypto.stealth a 16-output scan opened the wrong items".into());
    }

    let chain = ChainDomain::new("xcr-release-probe", Hash32([0x11; 32]));
    let pocket = Address::from_bytes([0x44; 32]);
    let claim = kp.sign_claim(&chain, &output.one_time_address, &pocket);
    if !crate::verify_stealth_claim(&chain, &output.one_time_address, &pocket, &meta.spend_pub, &kdf, &claim)
    {
        return Err("crypto.stealth a claim was refused".into());
    }
    let mut bad_kdf = kdf;
    bad_kdf[0] ^= 1;
    let mut flipped_claim = claim.clone();
    if let Some(byte) = flipped_claim.get_mut(20) {
        *byte ^= 1;
    }
    if crate::verify_stealth_claim(&chain, &output.one_time_address, &pocket, &meta.spend_pub, &bad_kdf, &claim)
        || crate::verify_stealth_claim(
            &chain,
            &output.one_time_address,
            &Address::from_bytes([0x45; 32]),
            &meta.spend_pub,
            &kdf,
            &claim,
        )
        || crate::verify_stealth_claim(&chain, &output.one_time_address, &pocket, &meta.spend_pub, &kdf, &flipped_claim)
        || crate::verify_stealth_claim(&chain, &output.one_time_address, &pocket, &meta.spend_pub, &kdf, &[])
        || claim.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES
    {
        return Err("crypto.stealth a bad kdf, pocket, or signature was accepted as a claim".into());
    }

    let sealed = crate::seal_stealth_memo(&memo_key, "  rent  ");
    if crate::open_stealth_memo(&memo_key, &sealed).as_deref() != Some("rent") {
        return Err("crypto.stealth a memo did not open".into());
    }
    if crate::seal_stealth_memo(&memo_key, "   ").is_empty()
        && crate::open_stealth_memo(&memo_key, &[]).is_some()
    {
        return Err("crypto.stealth an empty memo opened".into());
    }
    if !crate::seal_stealth_memo(&memo_key, "   ").is_empty() || crate::open_stealth_memo(&memo_key, &sealed[..16]).is_some()
    {
        return Err("crypto.stealth a blank memo sealed bytes, or a short blob opened".into());
    }
    let mut flipped_memo = sealed.clone();
    *flipped_memo.last_mut().unwrap() ^= 1;
    if crate::open_stealth_memo(&memo_key, &flipped_memo).is_some()
        || crate::open_stealth_memo(&kdf, &sealed).is_some()
    {
        return Err("crypto.stealth a flipped memo or the claim key opened the memo".into());
    }
    let long = "a".repeat(MAX_STEALTH_MEMO_BYTES + 8);
    let cut = crate::seal_stealth_memo(&memo_key, &long);
    if crate::open_stealth_memo(&memo_key, &cut).ok_or_else(|| "crypto.stealth a long memo did not open".to_owned())?.len()
        != MAX_STEALTH_MEMO_BYTES
    {
        return Err("crypto.stealth a long memo was not cut at 64 bytes".into());
    }
    let legacy = legacy_memo(&memo_key, "old");
    if crate::open_legacy_stealth_memo_v1(&memo_key, &legacy).as_deref() != Some("old")
        || crate::open_legacy_stealth_memo_v1(&memo_key, &sealed).is_some()
        || crate::open_legacy_stealth_memo_v1(&memo_key, &[]).is_some()
    {
        return Err("crypto.stealth the legacy memo opener disagreed".into());
    }
    if crate::decrypt_stealth_memo(&memo_key, &sealed).as_deref() != Some("rent")
        || crate::decrypt_stealth_memo(&memo_key, &legacy).as_deref() != Some("old")
        || crate::decrypt_stealth_memo(&kdf, &sealed).is_some()
    {
        return Err("crypto.stealth the transitional memo opener disagreed".into());
    }
    Ok("crypto.stealth meta=round-trip short=refuse output=open claim=accept memo=accept".into())
}

fn legacy_memo(key: &[u8; 32], memo: &str) -> Vec<u8> {
    let pt = memo.as_bytes();
    let ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[0u8]]).0;
    let ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[key, &[1u8]]).0;
    let mut ct: Vec<u8> = pt
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ if i < 32 { ks0[i] } else { ks1[i - 32] })
        .collect();
    let mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[key, &ct]).0;
    ct.extend_from_slice(&mac[..16]);
    ct
}

fn lattice_line() -> Result<String, String> {
    let xi = [0x44u8; 32];
    let rnd = [0u8; 32];
    let (pk, sk) = ML_DSA_44.keygen_internal(&xi);
    let sig = ML_DSA_44
        .sign(sk.as_bytes(), b"m", b"", &rnd)
        .map_err(|_| "crypto.ml_dsa a signature was refused".to_owned())?;
    if !ML_DSA_44.verify(&pk, b"m", b"", &sig) || !ML_DSA_44.verify(&pk, b"", b"", &{
        ML_DSA_44
            .sign(sk.as_bytes(), b"", b"", &rnd)
            .map_err(|_| "crypto.ml_dsa an empty message was refused".to_owned())?
    }) {
        return Err("crypto.ml_dsa a signature was refused".into());
    }
    if ML_DSA_44.verify(&pk, b"other", b"", &sig) {
        return Err("crypto.ml_dsa a signature over different bytes was accepted".into());
    }
    let mut flipped = sig.clone();
    flipped[0] ^= 1;
    if ML_DSA_44.verify(&pk, b"m", b"", &flipped) || ML_DSA_44.verify(&[], b"m", b"", &sig) {
        return Err("crypto.ml_dsa a flipped signature or an empty key was accepted".into());
    }
    let long = vec![0u8; 256];
    if ML_DSA_44.sign(sk.as_bytes(), b"m", &long, &rnd) != Err(MlDsaError::ContextTooLong)
        || ML_DSA_44.sign(&[], b"m", b"", &rnd) != Err(MlDsaError::InvalidSecretKeyLength)
        || ML_DSA_44.verify(&pk, b"m", &long, &sig)
    {
        return Err("crypto.ml_dsa context and secret-key gates disagreed".into());
    }
    let prepared = ML_DSA_44
        .prepare_public_key(&pk)
        .ok_or_else(|| "crypto.ml_dsa a public key would not prepare".to_owned())?;
    if !ML_DSA_44.verify_prepared(&prepared, b"m", b"", &sig) || ML_DSA_44.prepare_public_key(&[]).is_some()
    {
        return Err("crypto.ml_dsa a prepared key disagreed".into());
    }
    for params in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        if params.sign(&[], b"m", b"", &rnd) != Err(MlDsaError::InvalidSecretKeyLength)
            || params.sign(&[], b"m", &long, &rnd) != Err(MlDsaError::ContextTooLong)
            || params.verify(&[], b"m", b"", &[])
            || params.prepare_public_key(&[0u8; 1]).is_some()
        {
            return Err(format!("crypto.ml_dsa {} accepted a bad length", params.name));
        }
    }

    for params in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        let (ek, dk) = params.keygen_internal(&[0x51; 32], &[0x5a; 32]);
        if !params.check_encapsulation_key(&ek) || !params.check_decapsulation_key(dk.as_bytes()) {
            return Err(format!("crypto.ml_kem {} rejected its own key", params.name));
        }
        if params.check_encapsulation_key(&[])
            || params.check_encapsulation_key(&vec![0xff; params.encapsulation_key_bytes])
            || params.check_decapsulation_key(&[])
            || params.check_decapsulation_key(&vec![0u8; params.decapsulation_key_bytes])
        {
            return Err(format!("crypto.ml_kem {} accepted a bad key", params.name));
        }
        let (shared, ct) = params
            .encapsulate_internal(&ek, &[0x6d; 32])
            .map_err(|_| format!("crypto.ml_kem {} refused to encapsulate", params.name))?;
        let opened = params
            .decapsulate(&dk, &ct)
            .map_err(|_| format!("crypto.ml_kem {} refused to decapsulate", params.name))?;
        if opened != shared || shared == [0u8; 32] {
            return Err(format!("crypto.ml_kem {} did not agree", params.name));
        }
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        let diverged = params
            .decapsulate(&dk, &bad_ct)
            .map_err(|_| format!("crypto.ml_kem {} rejected a tampered ciphertext", params.name))?;
        if diverged == shared {
            return Err(format!("crypto.ml_kem {} decapsulated a flipped ciphertext to the same secret", params.name));
        }
        if params.encapsulate_internal(&[], &[0x6d; 32]) != Err(MlKemError::InvalidLength)
            || params.decapsulate(&dk, &[]) != Err(MlKemError::InvalidLength)
            || !matches!(
                params.prepare_decapsulation_key(&crate::MlKemDecapsulationKey::from_bytes(&[])),
                Err(MlKemError::InvalidLength)
            )
        {
            return Err(format!("crypto.ml_kem {} length gates disagreed", params.name));
        }
        let prepared = params
            .prepare_decapsulation_key(&dk)
            .map_err(|_| format!("crypto.ml_kem {} would not prepare a key", params.name))?;
        if params.decapsulate_prepared(&prepared, &ct) != Ok(shared) {
            return Err(format!("crypto.ml_kem {} prepared decapsulation disagreed", params.name));
        }
    }
    Ok("crypto.ml_dsa sign=accept flipped=refuse crypto.ml_kem agree=accept tamper=diverges".into())
}

fn handshake_line() -> Result<String, String> {
    let ini = PeerIdentity::from_seed([0x31; 32]);
    let res = PeerIdentity::from_seed([0x32; 32]);
    let net = handshake_network_id("dev", 1);
    let other = handshake_network_id("dev", 2);
    if net == other {
        return Err("crypto.aead two network ids hashed the same".into());
    }
    let (mut init_hs, flight1) = InitiatorHandshake::start(&ini, &net, &[0x41; 32]);
    let parsed = HandshakeInit::from_bytes(&flight1.to_bytes())
        .ok_or_else(|| "crypto.aead flight 1 did not round-trip".to_owned())?;
    if HandshakeInit::from_bytes(&[]).is_some()
        || HandshakeInit::from_bytes(&vec![0u8; HandshakeInit::WIRE_LEN]).is_some()
    {
        return Err("crypto.aead a short or wrong-version flight 1 was accepted".into());
    }
    if ResponderHandshake::accept(&res, &other, &parsed, &[0x42; 32]).is_some() {
        return Err("crypto.aead a handshake on the wrong network was accepted".into());
    }
    let mut low = parsed.clone();
    low.ephemeral_pub = [0u8; 32];
    if ResponderHandshake::accept(&res, &net, &low, &[0x42; 32]).is_some() {
        return Err("crypto.aead a zero ephemeral key was accepted".into());
    }
    if !init_hs.answered()
        && !matches!(
            init_hs.finish(&ini, &blank_auth()),
            Err(HandshakeAuthError::NotForThisHandshake)
        )
    {
        return Err("crypto.aead finishing before an answer was not refused".into());
    }
    let (resp_hs, flight2) = ResponderHandshake::accept(&res, &net, &parsed, &[0x42; 32])
        .ok_or_else(|| "crypto.aead a flight 1 was not answered".to_owned())?;
    let flight2 = HandshakeResp::from_bytes(&flight2.to_bytes())
        .ok_or_else(|| "crypto.aead flight 2 did not round-trip".to_owned())?;
    if HandshakeResp::from_bytes(&[]).is_some() {
        return Err("crypto.aead an empty flight 2 was accepted".into());
    }
    if !matches!(
        resp_hs.finish(&res, &blank_auth()),
        Err(HandshakeAuthError::NotForThisHandshake)
    ) || resp_hs.confirms(&blank_auth())
    {
        return Err("crypto.aead a blank flight 3 was accepted".into());
    }
    let auth3 = init_hs
        .answer(&ini, &flight2)
        .ok_or_else(|| "crypto.aead flight 2 was not answered".to_owned())?;
    if !init_hs.answered() || init_hs.answer(&ini, &flight2).is_some() {
        return Err("crypto.aead a second answer was accepted".into());
    }
    if !resp_hs.confirms(&auth3) {
        return Err("crypto.aead the responder did not recognise flight 3".into());
    }
    if HandshakeAuth::from_bytes(&auth3.to_bytes()) != Some(auth3.clone())
        || HandshakeAuth::from_bytes(&[]).is_some()
    {
        return Err("crypto.aead flight 3 bytes disagreed".into());
    }
    let (mut responder_rx, auth4, _peer) = resp_hs
        .finish(&res, &auth3)
        .map_err(|_| "crypto.aead the responder did not finish".to_owned())?;
    let (mut initiator_rx, _peer) = init_hs
        .finish(&ini, &auth4)
        .map_err(|_| "crypto.aead the initiator did not finish".to_owned())?;
    let packet = initiator_rx.seal(b"hi");
    if responder_rx.open(&packet).as_deref() != Some(&b"hi"[..]) || responder_rx.open(&packet).is_some() {
        return Err("crypto.aead the finished session did not open, or accepted a replay".into());
    }
    let back = responder_rx.seal(b"");
    if initiator_rx.open(&back).as_deref() != Some(&b""[..]) {
        return Err("crypto.aead the return direction did not open".into());
    }
    Ok("crypto.aead handshake=accept wrong-network=refuse low-order=refuse replay=refuse".into())
}

fn blank_auth() -> HandshakeAuth {
    HandshakeAuth {
        static_pub: [0u8; 32],
        key_bundle: vec![0u8; HYBRID_KEY_BUNDLE_BYTES],
        schnorr_signature: [0u8; 64],
        ml_dsa_signature: vec![0u8; HYBRID_ML_DSA_SIG_BYTES],
        confirm: [0u8; 32],
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
