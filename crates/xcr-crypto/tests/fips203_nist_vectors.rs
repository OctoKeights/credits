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

//! Checks `xcr-crypto`'s from-scratch ML-KEM (FIPS 203) against the official NIST ACVP test
//! vectors (`tests/vectors/fips203/`, see its README for provenance), for all three parameter
//! sets:
//! - `keyGen`: every `(d, z)` seed must produce the expected encapsulation and decapsulation key.
//! - `encapsulation`: every `(ek, m)` must produce the expected ciphertext and shared secret, and
//!   decapsulating that ciphertext with the case's `dk` must give the same secret.
//! - `decapsulation`: every `(dk, c)` must produce the expected secret, including the implicit
//!   rejection secret for invalid ciphertexts.
//! - `encapsulationKeyCheck` / `decapsulationKeyCheck`: the FIPS 203 §7.2/§7.3 input checks must
//!   accept and reject exactly as NIST expects.

use std::fs;
use std::path::PathBuf;

use xcr_crypto::{ML_KEM_512, ML_KEM_768, ML_KEM_1024, MlKemDecapsulationKey, MlKemParams};

// ---------------------------------------------------------------------------------------------
// Minimal JSON reader (shared shape with fips204_nist_vectors.rs; the crate has no dependencies)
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
        .join("tests/vectors/fips203")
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

fn params(name: &str) -> MlKemParams {
    match name {
        "ML-KEM-512" => ML_KEM_512,
        "ML-KEM-768" => ML_KEM_768,
        "ML-KEM-1024" => ML_KEM_1024,
        other => panic!("unknown parameter set {other}"),
    }
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32 bytes")
}

#[test]
fn ml_kem_key_generation() {
    let doc = load("ML-KEM-keyGen-FIPS203-internalProjection.json");
    let mut checked = 0;
    for group in doc.arr("testGroups") {
        let p = params(group.str("parameterSet"));
        for t in group.arr("tests") {
            let (ek, dk) = p.keygen_internal(&arr32(&t.hex("d")), &arr32(&t.hex("z")));
            let id = t.num("tcId");
            assert_eq!(ek, t.hex("ek"), "{} keyGen tc {id}: ek", p.name);
            assert_eq!(
                dk.as_bytes(),
                &t.hex("dk")[..],
                "{} keyGen tc {id}: dk",
                p.name
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 75);
}

#[test]
fn ml_kem_encapsulation_decapsulation_and_key_checks() {
    let doc = load("ML-KEM-encapDecap-FIPS203-internalProjection.json");
    let (mut enc, mut dec, mut ek_checks, mut dk_checks) = (0, 0, 0, 0);
    for group in doc.arr("testGroups") {
        let p = params(group.str("parameterSet"));
        let function = group.str("function");
        for t in group.arr("tests") {
            let id = t.num("tcId");
            match function {
                "encapsulation" => {
                    let (k, c) = p
                        .encapsulate_internal(&t.hex("ek"), &arr32(&t.hex("m")))
                        .unwrap_or_else(|e| panic!("{} encaps tc {id}: {e}", p.name));
                    assert_eq!(c, t.hex("c"), "{} encaps tc {id}: c", p.name);
                    assert_eq!(k.to_vec(), t.hex("k"), "{} encaps tc {id}: k", p.name);
                    let dk = MlKemDecapsulationKey::from_bytes(&t.hex("dk"));
                    assert_eq!(
                        p.decapsulate(&dk, &c).unwrap(),
                        k,
                        "{} round trip {id}",
                        p.name
                    );
                    enc += 1;
                }
                "decapsulation" => {
                    let dk = MlKemDecapsulationKey::from_bytes(&t.hex("dk"));
                    let k = p
                        .decapsulate(&dk, &t.hex("c"))
                        .unwrap_or_else(|e| panic!("{} decaps tc {id}: {e}", p.name));
                    assert_eq!(k.to_vec(), t.hex("k"), "{} decaps tc {id}: k", p.name);
                    dec += 1;
                }
                "encapsulationKeyCheck" => {
                    let ok = p.check_encapsulation_key(&t.hex("ek"));
                    assert_eq!(ok, t.bool("testPassed"), "{} ek check tc {id}", p.name);
                    ek_checks += 1;
                }
                "decapsulationKeyCheck" => {
                    let ok = p.check_decapsulation_key(&t.hex("dk"));
                    assert_eq!(ok, t.bool("testPassed"), "{} dk check tc {id}", p.name);
                    dk_checks += 1;
                }
                other => panic!("unexpected function {other}"),
            }
        }
    }
    println!(
        "ML-KEM: {enc} encapsulation, {dec} decapsulation, {ek_checks} ek checks, {dk_checks} dk checks"
    );
    assert_eq!(enc + dec + ek_checks + dk_checks, 165);
    assert!(enc > 0 && dec > 0 && ek_checks > 0 && dk_checks > 0);
}
