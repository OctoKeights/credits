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

//! Checks `xcr-crypto`'s from-scratch ML-DSA (FIPS 204) against the official NIST ACVP test
//! vectors (`tests/vectors/fips204/`, see its README for provenance), for all three parameter
//! sets:
//! - `keyGen`: every case must produce the expected public and secret key from its seed.
//! - `sigGen`: every case must produce the expected signature byte for byte, deterministic and
//!   hedged, through the pure (context string), internal (`M'`) and external-`μ` interfaces.
//!   Each produced signature must also verify.
//! - `sigVer`: every case must accept or reject exactly as NIST expects (tampered signatures,
//!   hints, commitments and messages).
//!
//! HashML-DSA (`preHash`) groups are skipped because Credits doesn't implement pre-hashed
//! signing. They're counted and reported, never silently ignored.

use std::fs;
use std::path::PathBuf;

use xcr_crypto::{ML_DSA_44, ML_DSA_65, ML_DSA_87, MlDsaParams};

// ---------------------------------------------------------------------------------------------
// Minimal JSON reader (enough for ACVP files; the crate has no dependencies)
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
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
    fn bool(&self, key: &str) -> bool {
        match self.field(key) {
            Json::Bool(b) => *b,
            other => panic!("{key} is not a bool: {other:?}"),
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

fn load(name: &str) -> Json {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/fips204")
        .join(name);
    let text = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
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

fn params(name: &str) -> MlDsaParams {
    match name {
        "ML-DSA-44" => ML_DSA_44,
        "ML-DSA-65" => ML_DSA_65,
        "ML-DSA-87" => ML_DSA_87,
        other => panic!("unknown parameter set {other}"),
    }
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32 bytes")
}

fn arr64(v: &[u8]) -> [u8; 64] {
    v.try_into().expect("64 bytes")
}

/// Which FIPS 204 interface a test group exercises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interface {
    /// Algorithms 2/3: message + context string.
    Pure,
    /// Algorithms 7/8 on `M'`.
    Internal,
    /// Algorithms 7/8 with an external `μ`.
    ExternalMu,
}

fn interface(group: &Json) -> Option<Interface> {
    let iface = group.str("signatureInterface");
    let pre = group.str("preHash");
    match (iface, pre, group.bool("externalMu")) {
        ("external", "pure", false) => Some(Interface::Pure),
        ("internal", "none", false) => Some(Interface::Internal),
        ("internal", "none", true) => Some(Interface::ExternalMu),
        ("external", "preHash", _) => None,
        other => panic!("unexpected test group shape {other:?}"),
    }
}

#[test]
fn ml_dsa_key_generation() {
    let doc = load("ML-DSA-keyGen-FIPS204-internalProjection.json");
    assert_eq!(doc.str("algorithm"), "ML-DSA");
    assert_eq!(doc.str("mode"), "keyGen");
    let mut checked = 0;
    for group in doc.arr("testGroups") {
        let p = params(group.str("parameterSet"));
        for case in group.arr("tests") {
            let tc = case.num("tcId");
            let (pk, sk) = p.keygen_internal(&arr32(&case.hex("seed")));
            assert_eq!(pk, case.hex("pk"), "{} tcId={tc} pk", p.name);
            assert_eq!(sk.as_bytes(), case.hex("sk"), "{} tcId={tc} sk", p.name);
            checked += 1;
        }
    }
    assert_eq!(checked, 75);
    println!("ML-DSA keyGen vectors passed: {checked}");
}

#[test]
fn ml_dsa_signature_generation() {
    let doc = load("ML-DSA-sigGen-FIPS204-internalProjection.json");
    assert_eq!(doc.str("mode"), "sigGen");
    let (mut checked, mut skipped_prehash) = (0, 0);
    for group in doc.arr("testGroups") {
        let p = params(group.str("parameterSet"));
        let tests = group.arr("tests");
        let Some(iface) = interface(group) else {
            skipped_prehash += tests.len();
            continue;
        };
        let deterministic = group.bool("deterministic");
        for case in tests {
            let tc = case.num("tcId");
            let rnd = if deterministic {
                [0u8; 32]
            } else {
                arr32(&case.hex("rnd"))
            };
            let sk = case.hex("sk");
            let pk = case.hex("pk");
            let want = case.hex("signature");
            let (got, verifies) = match iface {
                Interface::Pure => {
                    let (msg, ctx) = (case.hex("message"), case.hex("context"));
                    let sig = p.sign(&sk, &msg, &ctx, &rnd).unwrap();
                    let ok = p.verify(&pk, &msg, &ctx, &sig);
                    (sig, ok)
                }
                Interface::Internal => {
                    let msg = case.hex("message");
                    let sig = p.sign_internal(&sk, &msg, &rnd).unwrap();
                    let ok = p.verify_internal(&pk, &msg, &sig);
                    (sig, ok)
                }
                Interface::ExternalMu => {
                    let mu = arr64(&case.hex("mu"));
                    let sig = p.sign_mu(&sk, &mu, &rnd).unwrap();
                    let ok = p.verify_mu(&pk, &mu, &sig);
                    (sig, ok)
                }
            };
            assert_eq!(got, want, "{} {iface:?} tcId={tc} signature", p.name);
            assert!(verifies, "{} {iface:?} tcId={tc} own signature", p.name);
            checked += 1;
        }
    }
    assert_eq!(checked, 270);
    println!(
        "ML-DSA sigGen vectors passed: {checked} (skipped {skipped_prehash} HashML-DSA cases)"
    );
}

#[test]
fn ml_dsa_signature_verification() {
    let doc = load("ML-DSA-sigVer-FIPS204-internalProjection.json");
    assert_eq!(doc.str("mode"), "sigVer");
    let (mut checked, mut accepted, mut skipped_prehash) = (0, 0, 0);
    for group in doc.arr("testGroups") {
        let p = params(group.str("parameterSet"));
        let tests = group.arr("tests");
        let Some(iface) = interface(group) else {
            skipped_prehash += tests.len();
            continue;
        };
        for case in tests {
            let tc = case.num("tcId");
            let pk = case.hex("pk");
            let sig = case.hex("signature");
            let got = match iface {
                Interface::Pure => p.verify(&pk, &case.hex("message"), &case.hex("context"), &sig),
                Interface::Internal => p.verify_internal(&pk, &case.hex("message"), &sig),
                Interface::ExternalMu => p.verify_mu(&pk, &arr64(&case.hex("mu")), &sig),
            };
            let want = case.bool("testPassed");
            assert_eq!(
                got,
                want,
                "{} {iface:?} tcId={tc} ({})",
                p.name,
                case.str("reason")
            );
            accepted += want as usize;
            checked += 1;
        }
    }
    assert_eq!(checked, 135);
    assert!(
        accepted > 0 && accepted < checked,
        "need both valid and invalid cases"
    );
    println!(
        "ML-DSA sigVer vectors passed: {checked} ({accepted} valid, {} rejected; skipped {skipped_prehash} HashML-DSA cases)",
        checked - accepted
    );
}
