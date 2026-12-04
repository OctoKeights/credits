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

//! Differential tests of `xcr-crypto` against independent implementations.
//!
//! `xcr-core` builds with no third-party crates, so this tool lives outside its workspace (own
//! `Cargo.toml`, `[workspace]` and `Cargo.lock`) and is never part of a node or wallet build.
//! It feeds the same random inputs to `xcr-crypto` and to the reference crates and requires
//! byte-identical outputs and identical accept/reject decisions:
//!
//! | `xcr-crypto` | Reference |
//! |---|---|
//! | ML-KEM-512/768/1024 key generation, encapsulation, decapsulation (incl. implicit rejection) | RustCrypto `ml-kem` |
//! | ML-DSA-44/65/87 key generation, signing (pure, internal, hedged), verification of valid and tampered signatures | RustCrypto `ml-dsa` |
//! | X25519 | `x25519-dalek` |
//! | Edwards25519 fixed- and variable-base scalar multiplication, point decoding, scalar arithmetic | `curve25519-dalek` |
//! | SHA-256, SHA3-256, SHA3-512, SHAKE256, BLAKE2b-512 | RustCrypto `sha2`, `sha3`, `shake`, `blake2` |
//! | ChaCha20-Poly1305 seal and open | RustCrypto `chacha20poly1305` |
//! | Argon2id | RustCrypto `argon2` |
//!
//! It also runs the NIST ACVP key-generation vectors that `xcr-crypto` keeps
//! (`crates/xcr-crypto/tests/vectors`) through the reference crates, so the two
//! implementations and NIST's expected values are checked against each other, and the C2SP
//! Wycheproof ML-KEM-768 encapsulation, ML-DSA-65 verification and X25519 vectors
//! (`crates/xcr-crypto/tests/vectors/wycheproof`), where both implementations must give
//! Wycheproof's expected outcome.
//!
//! ```text
//! cargo run --release --manifest-path tools/differential/Cargo.toml -- [ITERATIONS] [SEED]
//! ```

#![allow(deprecated)] // the expanded ML-KEM/ML-DSA key encodings are what xcr-crypto stores

use std::process::ExitCode;

use chacha20poly1305::aead::{AeadInOut, KeyInit as _};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ml_dsa::Keypair as _;
use ml_kem::{Decapsulate as _, ExpandedKeyEncoding as _, KeyExport as _};
use sha2::Digest as _;
use shake::{ExtendableOutput as _, Update as _, XofReader as _};

/// xorshift64* for test inputs.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
    fn vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next_u64() % (max_len as u64 + 1)) as usize;
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }
}

/// Counts checks and records mismatches.
#[derive(Default)]
struct Report {
    checks: u64,
    failures: Vec<String>,
}

impl Report {
    fn eq<T: PartialEq + std::fmt::Debug>(&mut self, what: &str, ours: T, reference: T) {
        self.checks += 1;
        if ours != reference && self.failures.len() < 50 {
            self.failures.push(format!(
                "{what}: xcr-crypto {ours:?} != reference {reference:?}"
            ));
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

// ------------------------------------------------------------------------------------------
// ML-KEM
// ------------------------------------------------------------------------------------------

macro_rules! ml_kem_case {
    ($r:expr, $rng:expr, $ours:expr, $Ref:ty) => {{
        let (r, rng) = ($r, $rng);
        let ours = $ours;
        let name = ours.name;
        let d = rng.bytes::<32>();
        let z = rng.bytes::<32>();
        let (ek, dk) = ours.keygen_internal(&d, &z);
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);
        let ref_dk = ml_kem::DecapsulationKey::<$Ref>::from_seed(seed.into());
        let ref_ek = ref_dk.encapsulation_key().clone();
        r.eq(
            &format!("{name} ek"),
            ek.clone(),
            ref_ek.to_bytes().to_vec(),
        );
        r.eq(
            &format!("{name} dk"),
            dk.as_bytes().to_vec(),
            ref_dk.to_expanded_bytes().to_vec(),
        );

        let m = rng.bytes::<32>();
        let (key, c) = ours.encapsulate_internal(&ek, &m).expect("own key");
        let (ref_c, ref_key) = ref_ek.encapsulate_deterministic(&m.into());
        r.eq(&format!("{name} ciphertext"), c.clone(), ref_c.to_vec());
        r.eq(
            &format!("{name} shared key"),
            key.to_vec(),
            ref_key.to_vec(),
        );

        // A valid ciphertext, one with a flipped bit, and random bytes (implicit rejection).
        let mut flipped = c.clone();
        let at = (rng.next_u64() as usize) % flipped.len();
        flipped[at] ^= 1 << (rng.next_u64() % 8);
        let mut random = vec![0u8; c.len()];
        rng.fill(&mut random);
        for (label, ct) in [("valid", c), ("flipped", flipped), ("random", random)] {
            let ours_k = ours.decapsulate(&dk, &ct).expect("right length");
            let ref_ct = ct.as_slice().try_into().expect("right length");
            let ref_k = ref_dk.decapsulate(&ref_ct);
            r.eq(
                &format!("{name} decaps {label}"),
                ours_k.to_vec(),
                ref_k.to_vec(),
            );
            let prepared = ours.prepare_decapsulation_key(&dk).expect("own key");
            let prep_k = ours
                .decapsulate_prepared(&prepared, &ct)
                .expect("right length");
            r.eq(&format!("{name} prepared decaps {label}"), prep_k, ours_k);
        }
    }};
}

fn ml_kem(r: &mut Report, rng: &mut Rng, iterations: usize) {
    for _ in 0..iterations {
        ml_kem_case!(&mut *r, &mut *rng, xcr_crypto::ML_KEM_512, ml_kem::MlKem512);
        ml_kem_case!(&mut *r, &mut *rng, xcr_crypto::ML_KEM_768, ml_kem::MlKem768);
        ml_kem_case!(
            &mut *r,
            &mut *rng,
            xcr_crypto::ML_KEM_1024,
            ml_kem::MlKem1024
        );
    }
}

// ------------------------------------------------------------------------------------------
// ML-DSA
// ------------------------------------------------------------------------------------------

macro_rules! ml_dsa_case {
    ($r:expr, $rng:expr, $ours:expr, $Ref:ty) => {{
        let (r, rng) = ($r, $rng);
        let ours = $ours;
        let name = ours.name;
        let xi = rng.bytes::<32>();
        let (pk, sk) = ours.keygen_internal(&xi);
        let ref_sk = ml_dsa::SigningKey::<$Ref>::from_seed(&xi.into());
        let ref_vk = ref_sk.verifying_key();
        r.eq(&format!("{name} pk"), pk.clone(), ref_vk.encode().to_vec());
        r.eq(
            &format!("{name} sk"),
            sk.as_bytes().to_vec(),
            ref_sk.expanded_key().to_expanded().to_vec(),
        );

        let message = rng.vec(200);
        let context = rng.vec(32);
        // Pure ML-DSA, deterministic.
        let sig = ours
            .sign(sk.as_bytes(), &message, &context, &[0u8; 32])
            .expect("signs");
        let ref_sig = ref_sk
            .expanded_key()
            .sign_deterministic(&message, &context)
            .expect("signs");
        r.eq(
            &format!("{name} pure signature"),
            sig.clone(),
            ref_sig.encode().to_vec(),
        );
        // Internal interface, hedged with chosen randomness.
        let rnd = rng.bytes::<32>();
        let sig_int = ours
            .sign_internal(sk.as_bytes(), &message, &rnd)
            .expect("signs");
        let ref_int = ref_sk
            .expanded_key()
            .sign_internal(&[&message], &rnd.into());
        r.eq(
            &format!("{name} internal signature"),
            sig_int,
            ref_int.encode().to_vec(),
        );

        // Verification of the signature and of tampered copies: same verdicts.
        let mut cases = vec![(sig.clone(), message.clone())];
        for _ in 0..4 {
            let mut bad = sig.clone();
            let at = (rng.next_u64() as usize) % bad.len();
            bad[at] ^= 1 << (rng.next_u64() % 8);
            cases.push((bad, message.clone()));
        }
        let mut other = message.clone();
        other.push(1);
        cases.push((sig, other));
        for (s, m) in cases {
            let ours_ok = ours.verify(&pk, &m, &context, &s);
            let ref_ok = ml_dsa::Signature::<$Ref>::try_from(s.as_slice())
                .map(|s| ref_vk.verify_with_context(&m, &context, &s))
                .unwrap_or(false);
            r.eq(&format!("{name} verify"), ours_ok, ref_ok);
        }
    }};
}

fn ml_dsa(r: &mut Report, rng: &mut Rng, iterations: usize) {
    for _ in 0..iterations {
        ml_dsa_case!(&mut *r, &mut *rng, xcr_crypto::ML_DSA_44, ml_dsa::MlDsa44);
        ml_dsa_case!(&mut *r, &mut *rng, xcr_crypto::ML_DSA_65, ml_dsa::MlDsa65);
        ml_dsa_case!(&mut *r, &mut *rng, xcr_crypto::ML_DSA_87, ml_dsa::MlDsa87);
    }
}

// ------------------------------------------------------------------------------------------
// Curve25519
// ------------------------------------------------------------------------------------------

fn curve25519(r: &mut Report, rng: &mut Rng, iterations: usize) {
    use curve25519_dalek::{EdwardsPoint as DPoint, Scalar as DScalar};
    use xcr_crypto::{EdwardsPoint, Scalar};
    for _ in 0..iterations {
        let k = rng.bytes::<32>();
        let u = rng.bytes::<32>();
        r.eq(
            "x25519",
            xcr_crypto::x25519(&k, &u),
            x25519_dalek::x25519(k, u),
        );
        r.eq(
            "x25519 base",
            xcr_crypto::x25519_basepoint(&k),
            x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES),
        );

        let wide_a = rng.bytes::<64>();
        let wide_b = rng.bytes::<64>();
        let (a, b) = (
            Scalar::from_bytes_mod_order_wide(&wide_a),
            Scalar::from_bytes_mod_order_wide(&wide_b),
        );
        let (da, db) = (
            DScalar::from_bytes_mod_order_wide(&wide_a),
            DScalar::from_bytes_mod_order_wide(&wide_b),
        );
        r.eq("scalar reduce", a.0, da.to_bytes());
        r.eq("scalar add", (a + b).0, (da + db).to_bytes());
        r.eq("scalar sub", (a - b).0, (da - db).to_bytes());
        r.eq("scalar mul", (a * b).0, (da * db).to_bytes());
        r.eq("scalar neg", (-a).0, (-da).to_bytes());
        r.eq(
            "scalar invert",
            a.invert().map(|i| i.0),
            Some(da.invert().to_bytes()),
        );
        r.eq(
            "scalar canonical",
            Scalar::from_canonical_bytes(&wide_a[..32].try_into().unwrap()).map(|s| s.0),
            Option::from(DScalar::from_canonical_bytes(
                wide_a[..32].try_into().unwrap(),
            ))
            .map(|s: DScalar| s.to_bytes()),
        );

        let base = EdwardsPoint::mul_basepoint_ct(&a);
        let dbase = DPoint::mul_base(&da);
        r.eq(
            "edwards mul_base",
            base.to_bytes(),
            dbase.compress().to_bytes(),
        );
        r.eq(
            "edwards variable base",
            (b * &base).to_bytes(),
            (db * dbase).compress().to_bytes(),
        );
        r.eq(
            "edwards add",
            (base + EdwardsPoint::mul_basepoint_ct(&b)).to_bytes(),
            (dbase + DPoint::mul_base(&db)).compress().to_bytes(),
        );

        // Decoding random bytes: the same points accepted, and they encode back the same.
        // (Neither side sees a non-canonical encoding here; those are 2^-250 likely.)
        let bytes = rng.bytes::<32>();
        r.eq(
            "edwards decode",
            EdwardsPoint::from_bytes(&bytes).map(|p| p.to_bytes()),
            CompressedEdwardsY(bytes)
                .decompress()
                .map(|p| p.compress().to_bytes()),
        );
    }
}

/// Encodings where the two decoders are meant to differ: `curve25519-dalek` accepts a
/// y-coordinate at or above p and "negative zero" x, while `xcr-crypto` accepts only the
/// canonical encoding (RFC 8032 §5.1.3; docs/SECURITY.md). Here `xcr-crypto` must refuse them
/// all, and dalek's point must be the one the canonical encoding gives.
fn curve25519_non_canonical(r: &mut Report) {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut cases = Vec::new();
    for add in 0u8..19 {
        let mut b = p;
        b[0] += add;
        cases.push(b);
        b[31] |= 0x80;
        cases.push(b);
    }
    let mut negative_zero = [0u8; 32];
    negative_zero[0] = 1; // y = 1, x = 0
    negative_zero[31] |= 0x80;
    cases.push(negative_zero);
    for b in cases {
        r.eq(
            "edwards non-canonical refused",
            xcr_crypto::EdwardsPoint::from_bytes(&b).is_some(),
            false,
        );
    }
}

// ------------------------------------------------------------------------------------------
// Hashes, AEAD, password hashing
// ------------------------------------------------------------------------------------------

fn symmetric(r: &mut Report, rng: &mut Rng, iterations: usize) {
    for i in 0..iterations {
        let msg = rng.vec(if i % 16 == 0 { 4096 } else { 300 });
        r.eq(
            "sha256",
            xcr_crypto::sha256(&msg).to_vec(),
            sha2::Sha256::digest(&msg).to_vec(),
        );
        r.eq(
            "sha3-256",
            xcr_crypto::sha3_256(&msg).to_vec(),
            sha3::Sha3_256::digest(&msg).to_vec(),
        );
        r.eq(
            "sha3-512",
            xcr_crypto::sha3_512(&msg).to_vec(),
            sha3::Sha3_512::digest(&msg).to_vec(),
        );
        r.eq(
            "blake2b-512",
            xcr_crypto::blake2b_512(&msg).to_vec(),
            blake2::Blake2b512::digest(&msg).to_vec(),
        );
        let out_len = (rng.next_u64() % 400) as usize;
        let mut ours = vec![0u8; out_len];
        let mut x = xcr_crypto::Shake256::new();
        x.update(&msg);
        x.finalize_xof().squeeze(&mut ours);
        let mut theirs = vec![0u8; out_len];
        let mut h = shake::Shake256::default();
        h.update(&msg);
        h.finalize_xof().read(&mut theirs);
        r.eq("shake256", ours, theirs);

        let key = rng.bytes::<32>();
        let nonce = rng.bytes::<12>();
        let aad = rng.vec(64);
        let mut ours = msg.clone();
        let tag = xcr_crypto::chacha20poly1305::seal_in_place(&key, &nonce, &aad, &mut ours);
        let cipher = chacha20poly1305::ChaCha20Poly1305::new(&key.into());
        let mut theirs = msg.clone();
        let ref_tag = cipher
            .encrypt_inout_detached(&nonce.into(), &aad, theirs.as_mut_slice().into())
            .expect("encrypts");
        r.eq("chacha20poly1305 ciphertext", ours.clone(), theirs.clone());
        r.eq("chacha20poly1305 tag", tag.to_vec(), ref_tag.to_vec());
        let mut bad_tag = tag;
        bad_tag[(rng.next_u64() % 16) as usize] ^= 1;
        for (label, t) in [("valid", tag), ("forged", bad_tag)] {
            let mut a = ours.clone();
            let mut b = theirs.clone();
            let ours_ok =
                xcr_crypto::chacha20poly1305::open_in_place(&key, &nonce, &aad, &mut a, &t);
            let ref_ok = cipher
                .decrypt_inout_detached(&nonce.into(), &aad, b.as_mut_slice().into(), &t.into())
                .is_ok();
            r.eq(&format!("chacha20poly1305 open {label}"), ours_ok, ref_ok);
            if ours_ok && ref_ok {
                r.eq("chacha20poly1305 plaintext", a, b);
            }
        }
    }
    // Argon2id is slow; a few small cost settings.
    for (m_kib, t, p) in [(8, 1, 1), (32, 3, 1), (64, 2, 4), (256, 1, 2)] {
        let password = rng.vec(40);
        let mut salt = rng.vec(32);
        salt.resize(salt.len().max(8), 7);
        let ours: [u8; 32] =
            xcr_crypto::argon2id(xcr_crypto::Argon2Params { m_kib, t, p }, &password, &salt)
                .expect("valid parameters");
        let params = argon2::Params::new(m_kib, t, p, Some(32)).expect("valid parameters");
        let mut theirs = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(&password, &salt, &mut theirs)
            .expect("hashes");
        r.eq(&format!("argon2id m={m_kib} t={t} p={p}"), ours, theirs);
    }
}

// ------------------------------------------------------------------------------------------
// NIST ACVP key-generation vectors through both implementations
// ------------------------------------------------------------------------------------------

fn load(path: &str) -> serde_json::Value {
    let full = format!(
        "{}/../../crates/xcr-crypto/tests/vectors/{path}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&full).expect("read ACVP file")).expect("JSON")
}

fn acvp(r: &mut Report) {
    let kem = load("fips203/ML-KEM-keyGen-FIPS203-internalProjection.json");
    for group in kem["testGroups"].as_array().expect("groups") {
        let set = group["parameterSet"].as_str().expect("parameter set");
        for t in group["tests"].as_array().expect("tests") {
            let d: [u8; 32] = hex(t["d"].as_str().unwrap()).try_into().unwrap();
            let z: [u8; 32] = hex(t["z"].as_str().unwrap()).try_into().unwrap();
            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&d);
            seed[32..].copy_from_slice(&z);
            let want_ek = hex(t["ek"].as_str().unwrap());
            let want_dk = hex(t["dk"].as_str().unwrap());
            let (ours, (ref_ek, ref_dk)) = match set {
                "ML-KEM-512" => {
                    let k = ml_kem::DecapsulationKey::<ml_kem::MlKem512>::from_seed(seed.into());
                    (
                        xcr_crypto::ML_KEM_512,
                        (
                            k.encapsulation_key().to_bytes().to_vec(),
                            k.to_expanded_bytes().to_vec(),
                        ),
                    )
                }
                "ML-KEM-768" => {
                    let k = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed.into());
                    (
                        xcr_crypto::ML_KEM_768,
                        (
                            k.encapsulation_key().to_bytes().to_vec(),
                            k.to_expanded_bytes().to_vec(),
                        ),
                    )
                }
                _ => {
                    let k = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(seed.into());
                    (
                        xcr_crypto::ML_KEM_1024,
                        (
                            k.encapsulation_key().to_bytes().to_vec(),
                            k.to_expanded_bytes().to_vec(),
                        ),
                    )
                }
            };
            let (ek, dk) = ours.keygen_internal(&d, &z);
            r.eq(&format!("ACVP {set} ek (xcr)"), ek, want_ek.clone());
            r.eq(
                &format!("ACVP {set} dk (xcr)"),
                dk.as_bytes().to_vec(),
                want_dk.clone(),
            );
            r.eq(&format!("ACVP {set} ek (reference)"), ref_ek, want_ek);
            r.eq(&format!("ACVP {set} dk (reference)"), ref_dk, want_dk);
        }
    }
    let dsa = load("fips204/ML-DSA-keyGen-FIPS204-internalProjection.json");
    for group in dsa["testGroups"].as_array().expect("groups") {
        let set = group["parameterSet"].as_str().expect("parameter set");
        for t in group["tests"].as_array().expect("tests") {
            let xi: [u8; 32] = hex(t["seed"].as_str().unwrap()).try_into().unwrap();
            let want_pk = hex(t["pk"].as_str().unwrap());
            let want_sk = hex(t["sk"].as_str().unwrap());
            let (ours, ref_pk, ref_sk) = match set {
                "ML-DSA-44" => {
                    let k = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&xi.into());
                    (
                        xcr_crypto::ML_DSA_44,
                        k.verifying_key().encode().to_vec(),
                        k.expanded_key().to_expanded().to_vec(),
                    )
                }
                "ML-DSA-65" => {
                    let k = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&xi.into());
                    (
                        xcr_crypto::ML_DSA_65,
                        k.verifying_key().encode().to_vec(),
                        k.expanded_key().to_expanded().to_vec(),
                    )
                }
                _ => {
                    let k = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&xi.into());
                    (
                        xcr_crypto::ML_DSA_87,
                        k.verifying_key().encode().to_vec(),
                        k.expanded_key().to_expanded().to_vec(),
                    )
                }
            };
            let (pk, sk) = ours.keygen_internal(&xi);
            r.eq(&format!("ACVP {set} pk (xcr)"), pk, want_pk.clone());
            r.eq(
                &format!("ACVP {set} sk (xcr)"),
                sk.as_bytes().to_vec(),
                want_sk.clone(),
            );
            r.eq(&format!("ACVP {set} pk (reference)"), ref_pk, want_pk);
            r.eq(&format!("ACVP {set} sk (reference)"), ref_sk, want_sk);
        }
    }
}

// ------------------------------------------------------------------------------------------
// C2SP Wycheproof vectors through both implementations
// ------------------------------------------------------------------------------------------

/// Every Wycheproof case's expected outcome, as a bool (`valid` and `acceptable` mean the
/// operation succeeds; X25519 has no `invalid` cases).
fn wycheproof_cases(path: &str) -> Vec<(serde_json::Value, serde_json::Value, bool)> {
    let doc = load(path);
    let mut out = Vec::new();
    for g in doc["testGroups"].as_array().expect("groups") {
        for t in g["tests"].as_array().expect("tests") {
            let ok = t["result"].as_str().expect("result") != "invalid";
            out.push((g.clone(), t.clone(), ok));
        }
    }
    out
}

fn wycheproof(r: &mut Report) {
    let h = |v: &serde_json::Value| hex(v.as_str().unwrap_or(""));
    for (_, t, want) in wycheproof_cases("wycheproof/mlkem_768_encaps_test.json") {
        let (ek, m) = (h(&t["ek"]), h(&t["m"]));
        let m: [u8; 32] = m.try_into().expect("32-byte m");
        let ours = xcr_crypto::ML_KEM_768.encapsulate_internal(&ek, &m).ok();
        let theirs = ek
            .as_slice()
            .try_into()
            .ok()
            .and_then(|key| ml_kem::EncapsulationKey::<ml_kem::MlKem768>::new(&key).ok())
            .map(|ek| {
                let (c, k) = ek.encapsulate_deterministic(&m.into());
                (k.into(), c.to_vec())
            });
        r.eq("Wycheproof ML-KEM-768 encaps (xcr)", ours.is_some(), want);
        r.eq(
            "Wycheproof ML-KEM-768 encaps (reference)",
            theirs.is_some(),
            want,
        );
        r.eq("Wycheproof ML-KEM-768 encaps output", ours, theirs);
    }
    for (g, t, want) in wycheproof_cases("wycheproof/mldsa_65_verify_test.json") {
        let (pk, msg, ctx, sig) = (h(&g["publicKey"]), h(&t["msg"]), h(&t["ctx"]), h(&t["sig"]));
        let ours = xcr_crypto::ML_DSA_65.verify(&pk, &msg, &ctx, &sig);
        let theirs = pk
            .as_slice()
            .try_into()
            .ok()
            .map(ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode)
            .zip(ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig.as_slice()).ok())
            .is_some_and(|(vk, s)| vk.verify_with_context(&msg, &ctx, &s));
        r.eq("Wycheproof ML-DSA-65 verify (xcr)", ours, want);
        r.eq("Wycheproof ML-DSA-65 verify (reference)", theirs, want);
    }
    for (_, t, _) in wycheproof_cases("wycheproof/x25519_test.json") {
        let k: [u8; 32] = h(&t["private"]).try_into().expect("32 bytes");
        let u: [u8; 32] = h(&t["public"]).try_into().expect("32 bytes");
        let want = h(&t["shared"]);
        r.eq(
            "Wycheproof X25519 (xcr)",
            xcr_crypto::x25519(&k, &u).to_vec(),
            want.clone(),
        );
        r.eq(
            "Wycheproof X25519 (reference)",
            x25519_dalek::x25519(k, u).to_vec(),
            want,
        );
    }
}

/// One group of checks.
type Suite<'a> = dyn Fn(&mut Report, &mut Rng) + 'a;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let iterations: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(200);
    let seed: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or_else(|| {
        let mut b = [0u8; 8];
        xcr_crypto::os_random_fill(&mut b);
        u64::from_le_bytes(b)
    });
    println!("differential tests: {iterations} iterations, seed {seed}");
    let mut rng = Rng(seed | 1);
    let mut total = Report::default();
    let suites: [(&str, &Suite); 6] = [
        ("ML-KEM (ml-kem)", &|r, g| ml_kem(r, g, iterations)),
        ("ML-DSA (ml-dsa)", &|r, g| ml_dsa(r, g, iterations / 4 + 1)),
        ("Curve25519 (dalek)", &|r, g| {
            curve25519(r, g, iterations * 4);
            curve25519_non_canonical(r);
        }),
        ("hashes, AEAD, Argon2id", &|r, g| {
            symmetric(r, g, iterations * 4)
        }),
        ("NIST ACVP keyGen through both", &|r, _| acvp(r)),
        ("Wycheproof through both", &|r, _| wycheproof(r)),
    ];
    for (name, suite) in suites {
        let mut r = Report::default();
        suite(&mut r, &mut rng);
        println!(
            "{name:<32} {:>8} checks, {} mismatches",
            r.checks,
            r.failures.len()
        );
        total.checks += r.checks;
        total.failures.extend(r.failures);
    }
    if total.failures.is_empty() {
        println!("all {} checks agree", total.checks);
        ExitCode::SUCCESS
    } else {
        for f in &total.failures {
            println!("MISMATCH {f}");
        }
        ExitCode::FAILURE
    }
}
