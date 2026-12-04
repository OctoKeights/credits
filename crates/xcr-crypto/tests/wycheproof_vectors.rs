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

//! Checks `xcr-crypto` against the C2SP Wycheproof test vectors (`tests/vectors/wycheproof/`,
//! Apache-2.0, see its README for provenance and checksums). Wycheproof vectors are built to
//! catch known implementation mistakes: malformed and non-canonical inputs, boundary values,
//! malleable ciphertexts and signatures. Every case of every vendored file runs, and each
//! case's expected result must match:
//! - `valid`: the operation succeeds and gives exactly the expected output.
//! - `invalid`: the operation is refused (an error, `false`, or a type that cannot hold the
//!   input, e.g. a 12-byte nonce or a 64-byte seed).
//! - `acceptable` (X25519 only, low-order and non-canonical public keys): the raw function
//!   gives the RFC 7748 output, and Credits' callers refuse the all-zero shared secret.
//!
//! The files' SHA-256 digests are checked before use, so an edited copy fails the test.
//!
//! Sets run: ML-KEM-768 (`mlkem_768_*`: seed key generation, encapsulation with modulus
//! checks, decapsulation, semi-expanded decapsulation keys), ML-DSA-65 verification
//! (`mldsa_65_verify_test.json`), X25519 (`x25519_test.json`), ChaCha20-Poly1305
//! (`chacha20_poly1305_test.json`). `ed25519_test.json` is not run: `xcr-crypto` has no
//! RFC 8032 Ed25519 (its Curve25519 signatures are Credits' own Schnorr construction, see
//! `account_keys.rs`), so those vectors have nothing to test.

use std::fs;
use std::path::PathBuf;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{
    ML_DSA_65, ML_KEM_768, MlKemDecapsulationKey, StealthKeypair, derive_stealth_output, sha256,
    x25519,
};

// ---------------------------------------------------------------------------------------------
// Minimal JSON reader (same as fips203_nist_vectors.rs; the crate has no dependencies)
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
enum Json {
    Null,
    Bool(#[allow(dead_code)] bool), // parsed, but no Wycheproof field read here is a bool
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn field(&self, key: &str) -> &Json {
        self.get(key)
            .unwrap_or_else(|| panic!("missing JSON field {key}"))
    }
    fn str(&self, key: &str) -> &str {
        match self.field(key) {
            Json::Str(s) => s,
            other => panic!("{key} is not a string: {other:?}"),
        }
    }
    fn num(&self, key: &str) -> u64 {
        match self.field(key) {
            Json::Num(n) => *n as u64,
            other => panic!("{key} is not a number: {other:?}"),
        }
    }
    fn arr(&self, key: &str) -> &[Json] {
        match self.field(key) {
            Json::Arr(a) => a,
            other => panic!("{key} is not an array: {other:?}"),
        }
    }
    fn hex(&self, key: &str) -> Vec<u8> {
        hex(self.str(key))
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn expect(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.s[self.i], c,
            "JSON: expected '{}' at {}",
            c as char, self.i
        );
        self.i += 1;
    }
    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut fields = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(fields);
                }
                loop {
                    self.ws();
                    let key = self.string();
                    self.expect(b':');
                    let v = self.value();
                    fields.push((key, v));
                    self.ws();
                    match self.s[self.i] {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Json::Obj(fields);
                        }
                        c => panic!("JSON: unexpected '{}' at {}", c as char, self.i),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    match self.s[self.i] {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Json::Arr(items);
                        }
                        c => panic!("JSON: unexpected '{}' at {}", c as char, self.i),
                    }
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => {
                self.i += 4;
                Json::Bool(true)
            }
            b'f' => {
                self.i += 5;
                Json::Bool(false)
            }
            b'n' => {
                self.i += 4;
                Json::Null
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).unwrap();
                Json::Num(
                    text.parse()
                        .unwrap_or_else(|_| panic!("JSON: bad number {text}")),
                )
            }
        }
    }
    fn string(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return out,
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'u' => {
                            let code = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                            self.i += 4;
                            out.push(
                                char::from_u32(u32::from_str_radix(code, 16).unwrap())
                                    .unwrap_or('\u{fffd}'),
                            );
                        }
                        _ => panic!("JSON: bad escape at {}", self.i),
                    }
                }
                _ => {
                    // Copy a run of plain bytes at once (keeps UTF-8 intact).
                    let start = self.i - 1;
                    while self.s[self.i] != b'"' && self.s[self.i] != b'\\' {
                        self.i += 1;
                    }
                    out.push_str(std::str::from_utf8(&self.s[start..self.i]).unwrap());
                }
            }
        }
    }
}

/// Vendored files and their SHA-256 digests (same values as the README table).
const FILES: [(&str, &str); 7] = [
    (
        "mlkem_768_test.json",
        "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90",
    ),
    (
        "mlkem_768_encaps_test.json",
        "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713",
    ),
    (
        "mlkem_768_keygen_seed_test.json",
        "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4",
    ),
    (
        "mlkem_768_semi_expanded_decaps_test.json",
        "e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a",
    ),
    (
        "mldsa_65_verify_test.json",
        "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
    ),
    (
        "x25519_test.json",
        "35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d",
    ),
    (
        "chacha20_poly1305_test.json",
        "fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d",
    ),
];

fn load(name: &str) -> Json {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/wycheproof")
        .join(name);
    let text = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let expected = FILES
        .iter()
        .find(|(file, _)| *file == name)
        .unwrap_or_else(|| panic!("{name} is not in FILES"))
        .1;
    let digest: String = sha256(&text).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        digest, expected,
        "{name} differs from the vendored upstream file"
    );
    let mut p = Parser { s: &text, i: 0 };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, text.len(), "trailing data in {name}");
    v
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("bad hex"))
        .collect()
}

/// The expected result of one case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Valid,
    Invalid,
    Acceptable,
}

fn expect(t: &Json) -> Expect {
    match t.str("result") {
        "valid" => Expect::Valid,
        "invalid" => Expect::Invalid,
        "acceptable" => Expect::Acceptable,
        other => panic!("unknown Wycheproof result {other}"),
    }
}

/// Every test case of a file, with its group, after checking the header's count.
fn cases(doc: &Json) -> Vec<(&Json, &Json)> {
    let all: Vec<_> = doc
        .arr("testGroups")
        .iter()
        .flat_map(|g| g.arr("tests").iter().map(move |t| (g, t)))
        .collect();
    assert_eq!(all.len() as u64, doc.num("numberOfTests"), "case count");
    all
}

fn comment(t: &Json) -> &str {
    match t.get("comment") {
        Some(Json::Str(s)) => s,
        _ => "",
    }
}

fn flags(t: &Json) -> Vec<&str> {
    match t.get("flags") {
        Some(Json::Arr(items)) => items
            .iter()
            .map(|f| match f {
                Json::Str(s) => s.as_str(),
                other => panic!("flag is not a string: {other:?}"),
            })
            .collect(),
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// ML-KEM-768
// ---------------------------------------------------------------------------------------------

/// `seed` is `d ‖ z` (64 bytes). Any other length cannot reach `keygen_internal`, whose
/// arguments are two `[u8; 32]`.
fn split_seed(seed: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    (seed.len() == 64).then(|| {
        (
            seed[..32].try_into().unwrap(),
            seed[32..].try_into().unwrap(),
        )
    })
}

#[test]
fn wycheproof_ml_kem_768_seed_keygen_and_decapsulation() {
    let doc = load("mlkem_768_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (group, t) in cases(&doc) {
        assert_eq!(group.str("parameterSet"), "ML-KEM-768");
        let id = t.num("tcId");
        let outcome = split_seed(&t.hex("seed")).and_then(|(d, z)| {
            let (ek, dk) = ML_KEM_768.keygen_internal(&d, &z);
            if !t.str("ek").is_empty() {
                assert_eq!(ek, t.hex("ek"), "tc {id}: ek");
            }
            ML_KEM_768.decapsulate(&dk, &t.hex("c")).ok()
        });
        match expect(t) {
            Expect::Valid => {
                let k = outcome.unwrap_or_else(|| panic!("tc {id}: valid case refused"));
                assert_eq!(k.to_vec(), t.hex("K"), "tc {id}: K");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(outcome.is_none(), "tc {id}: invalid case accepted");
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (161, 40));
}

#[test]
fn wycheproof_ml_kem_768_seed_keygen() {
    let doc = load("mlkem_768_keygen_seed_test.json");
    let mut n = 0;
    for (_, t) in cases(&doc) {
        let id = t.num("tcId");
        assert_eq!(expect(t), Expect::Valid);
        let (d, z) = split_seed(&t.hex("seed")).expect("64-byte seed");
        let (ek, dk) = ML_KEM_768.keygen_internal(&d, &z);
        assert_eq!(ek, t.hex("ek"), "tc {id}: ek");
        assert_eq!(dk.as_bytes(), &t.hex("dk")[..], "tc {id}: dk");
        n += 1;
    }
    assert_eq!(n, 100);
}

#[test]
fn wycheproof_ml_kem_768_encapsulation_and_modulus_check() {
    let doc = load("mlkem_768_encaps_test.json");
    // A stealth meta-address whose ML-KEM key we swap for each invalid key: Credits' own
    // caller must refuse it too, not just the primitive.
    let meta = StealthKeypair::from_seed(&[0x5a; 32]).meta_address();
    let (mut valid, mut invalid) = (0, 0);
    for (_, t) in cases(&doc) {
        let id = t.num("tcId");
        let ek = t.hex("ek");
        let m: [u8; 32] = t.hex("m").try_into().expect("32-byte m");
        let outcome = ML_KEM_768.encapsulate_internal(&ek, &m);
        match expect(t) {
            Expect::Valid => {
                let (k, c) = outcome.unwrap_or_else(|e| panic!("tc {id}: valid case refused: {e}"));
                assert_eq!(c, t.hex("c"), "tc {id}: c");
                assert_eq!(k.to_vec(), t.hex("K"), "tc {id}: K");
                assert!(ML_KEM_768.check_encapsulation_key(&ek), "tc {id}: ek check");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(outcome.is_err(), "tc {id}: invalid ek accepted");
                assert!(
                    !ML_KEM_768.check_encapsulation_key(&ek),
                    "tc {id}: ek check"
                );
                let mut bad = meta.clone();
                bad.scan_kem_ek = ek;
                assert!(
                    derive_stealth_output(&bad, &[7; 32]).is_none(),
                    "tc {id}: stealth payment to an invalid ML-KEM key"
                );
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (133, 132));
}

#[test]
fn wycheproof_ml_kem_768_semi_expanded_decapsulation() {
    let doc = load("mlkem_768_semi_expanded_decaps_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (_, t) in cases(&doc) {
        let id = t.num("tcId");
        let dk = MlKemDecapsulationKey::from_bytes(&t.hex("dk"));
        let direct = ML_KEM_768.decapsulate(&dk, &t.hex("c")).ok();
        let prepared = ML_KEM_768
            .prepare_decapsulation_key(&dk)
            .and_then(|p| p.decapsulate(&t.hex("c")))
            .ok();
        assert_eq!(
            direct, prepared,
            "tc {id}: prepared and direct paths disagree"
        );
        match expect(t) {
            Expect::Valid => {
                let k = direct.unwrap_or_else(|| panic!("tc {id}: valid case refused"));
                assert_eq!(k.to_vec(), t.hex("K"), "tc {id}: K");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(
                    direct.is_none(),
                    "tc {id}: invalid case accepted ({:?})",
                    flags(t)
                );
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (3, 6));
}

// ---------------------------------------------------------------------------------------------
// ML-DSA-65 verification
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_ml_dsa_65_verify() {
    let doc = load("mldsa_65_verify_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (group, t) in cases(&doc) {
        let id = t.num("tcId");
        let pk = group.hex("publicKey");
        let msg = t.hex("msg");
        let ctx = match t.get("ctx") {
            Some(Json::Str(s)) => hex(s),
            _ => Vec::new(),
        };
        let sig = t.hex("sig");
        let ok = ML_DSA_65.verify(&pk, &msg, &ctx, &sig);
        // The prepared-key path (used by account and handshake verification) must agree.
        let ok_prepared = ML_DSA_65
            .prepare_public_key(&pk)
            .is_some_and(|p| ML_DSA_65.verify_prepared(&p, &msg, &ctx, &sig));
        assert_eq!(
            ok, ok_prepared,
            "tc {id}: prepared and direct paths disagree"
        );
        match expect(t) {
            Expect::Valid => {
                assert!(ok, "tc {id}: valid signature refused ({})", comment(t));
                valid += 1;
            }
            Expect::Invalid => {
                assert!(!ok, "tc {id}: invalid signature accepted ({})", comment(t));
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (79, 131));
}

// ---------------------------------------------------------------------------------------------
// X25519
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_x25519() {
    let doc = load("x25519_test.json");
    let meta = StealthKeypair::from_seed(&[0x3c; 32]).meta_address();
    let (mut valid, mut acceptable, mut zero_refused) = (0, 0, 0);
    for (group, t) in cases(&doc) {
        assert_eq!(group.str("curve"), "curve25519");
        let id = t.num("tcId");
        let private: [u8; 32] = t.hex("private").try_into().expect("32-byte private key");
        let public: [u8; 32] = t.hex("public").try_into().expect("32-byte public key");
        let shared = x25519(&private, &public);
        // RFC 7748 output, including the reduction of non-canonical u-coordinates and the
        // masking of bit 255, for valid and acceptable cases alike.
        assert_eq!(
            shared.to_vec(),
            t.hex("shared"),
            "tc {id}: shared ({:?})",
            flags(t)
        );
        match expect(t) {
            Expect::Valid => valid += 1,
            Expect::Acceptable => acceptable += 1,
            Expect::Invalid => panic!("tc {id}: X25519 set has no invalid cases"),
        }
        if shared == [0u8; 32] {
            // Low-order point: every clamped scalar gives zero, so Credits' stealth sender
            // (and, by the same check, the network handshake) must refuse it.
            let mut bad = meta.clone();
            bad.scan_pub = public;
            assert!(
                derive_stealth_output(&bad, &[9; 32]).is_none(),
                "tc {id}: stealth payment to a low-order X25519 key"
            );
            zero_refused += 1;
        }
    }
    assert_eq!((valid, acceptable), (264, 254));
    assert!(zero_refused > 0);
}

// ---------------------------------------------------------------------------------------------
// ChaCha20-Poly1305
// ---------------------------------------------------------------------------------------------

#[test]
fn wycheproof_chacha20_poly1305() {
    let doc = load("chacha20_poly1305_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for (group, t) in cases(&doc) {
        assert_eq!(
            (group.num("keySize"), group.num("tagSize")),
            (256, 128),
            "only 256-bit keys and 128-bit tags exist in this set"
        );
        let id = t.num("tcId");
        let key: [u8; 32] = t.hex("key").try_into().expect("32-byte key");
        // Cases with a wrong-size nonce carry no tag.
        let tag: Option<[u8; 16]> = t.hex("tag").try_into().ok();
        let (aad, msg, ct) = (t.hex("aad"), t.hex("msg"), t.hex("ct"));
        // A nonce that is not 12 bytes cannot be passed at all (`&[u8; 12]`).
        let nonce: Option<[u8; 12]> = t.hex("iv").try_into().ok();
        let opened = nonce.zip(tag).and_then(|(nonce, tag)| {
            let mut data = ct.clone();
            open_in_place(&key, &nonce, &aad, &mut data, &tag).then_some(data)
        });
        match expect(t) {
            Expect::Valid => {
                let nonce = nonce.expect("valid cases use 12-byte nonces");
                let mut data = msg.clone();
                let sealed_tag = seal_in_place(&key, &nonce, &aad, &mut data);
                assert_eq!(data, ct, "tc {id}: ct");
                assert_eq!(Some(sealed_tag), tag, "tc {id}: tag");
                assert_eq!(opened.as_deref(), Some(&msg[..]), "tc {id}: open");
                valid += 1;
            }
            Expect::Invalid => {
                assert!(
                    opened.is_none(),
                    "tc {id}: invalid case opened ({:?})",
                    flags(t)
                );
                invalid += 1;
            }
            Expect::Acceptable => panic!("tc {id}: unexpected acceptable"),
        }
    }
    assert_eq!((valid, invalid), (256, 69));
}
