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

//! Checks `xcr-crypto`'s from-scratch SHA-3 and SHAKE against **every** official NIST CAVP
//! byte-oriented FIPS 202 test vector (`tests/vectors/fips202/`, see its README for provenance):
//! ShortMsg, LongMsg, VariableOut, and the Monte Carlo tests from the NIST SHA3VS and
//! SHAKEVS validation documents.
//!
//! Every vector is checked twice: once through the one-shot function, and once through the
//! streaming API with the input (and, for SHAKE, the output) split at an uneven point.

use std::fs;
use std::path::PathBuf;

use xcr_crypto::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, sha3_224, sha3_256, sha3_384,
    sha3_512, shake128, shake256,
};

fn read_vectors(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/fips202")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| panic!("bad hex: {s}")))
        .collect()
}

enum Line<'a> {
    Header(&'a str, &'a str),
    Field(&'a str, &'a str),
}

/// Splits a CAVP `.rsp` file into `[key = value]` headers and `key = value` fields.
fn parse(text: &str) -> Vec<Line<'_>> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let (k, v) = inner.split_once('=').unwrap_or((inner, ""));
            out.push(Line::Header(k.trim(), v.trim()));
        } else {
            let (k, v) = line
                .split_once('=')
                .unwrap_or_else(|| panic!("unparseable line: {line}"));
            out.push(Line::Field(k.trim(), v.trim()));
        }
    }
    out
}

fn num(v: &str) -> usize {
    v.parse().unwrap_or_else(|_| panic!("bad number: {v}"))
}

/// Number of `key = ` result lines in the file, so a parser bug can't silently skip vectors.
fn expected_records(text: &str, key: &str) -> usize {
    text.lines()
        .filter(|l| l.trim_start().starts_with(&format!("{key} = ")))
        .count()
}

fn sha3(bits: usize, msg: &[u8]) -> Vec<u8> {
    match bits {
        224 => sha3_224(msg).to_vec(),
        256 => sha3_256(msg).to_vec(),
        384 => sha3_384(msg).to_vec(),
        512 => sha3_512(msg).to_vec(),
        _ => unreachable!(),
    }
}

fn sha3_streaming(bits: usize, msg: &[u8], split: usize) -> Vec<u8> {
    let (a, b) = msg.split_at(split);
    match bits {
        224 => Sha3_224::new()
            .update(a)
            .update(b)
            .clone()
            .finalize()
            .to_vec(),
        256 => Sha3_256::new()
            .update(a)
            .update(b)
            .clone()
            .finalize()
            .to_vec(),
        384 => Sha3_384::new()
            .update(a)
            .update(b)
            .clone()
            .finalize()
            .to_vec(),
        512 => Sha3_512::new()
            .update(a)
            .update(b)
            .clone()
            .finalize()
            .to_vec(),
        _ => unreachable!(),
    }
}

fn shake(security: usize, msg: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    match security {
        128 => shake128(msg, &mut out),
        256 => shake256(msg, &mut out),
        _ => unreachable!(),
    }
    out
}

fn shake_streaming(security: usize, msg: &[u8], split: usize, out_len: usize) -> Vec<u8> {
    let (a, b) = msg.split_at(split);
    let mut reader = match security {
        128 => {
            let mut x = Shake128::new();
            x.update(a).update(b);
            x.finalize_xof()
        }
        256 => {
            let mut x = Shake256::new();
            x.update(a).update(b);
            x.finalize_xof()
        }
        _ => unreachable!(),
    };
    let mut out = vec![0u8; out_len];
    let (first, rest) = out.split_at_mut(out_len / 3);
    reader.squeeze(first);
    reader.squeeze(rest);
    out
}

#[test]
fn sha3_short_and_long_messages() {
    let mut total = 0;
    for bits in [224, 256, 384, 512] {
        for kind in ["ShortMsg", "LongMsg"] {
            let name = format!("SHA3_{bits}{kind}.rsp");
            let text = read_vectors(&name);
            let (mut len, mut msg) = (None, None);
            let mut checked = 0;
            for line in parse(&text) {
                match line {
                    Line::Header("L", v) => assert_eq!(num(v), bits, "{name}"),
                    Line::Field("Len", v) => len = Some(num(v)),
                    Line::Field("Msg", v) => msg = Some(hex(v)),
                    Line::Field("MD", v) => {
                        let len_bits = len.take().expect("Len before MD");
                        assert_eq!(len_bits % 8, 0, "{name}: bit-oriented vector");
                        let full = msg.take().expect("Msg before MD");
                        let m = &full[..len_bits / 8];
                        let want = hex(v);
                        assert_eq!(sha3(bits, m), want, "{name} Len={len_bits}");
                        assert_eq!(
                            sha3_streaming(bits, m, m.len() / 3),
                            want,
                            "{name} Len={len_bits} (streaming)"
                        );
                        checked += 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(checked, expected_records(&text, "MD"), "{name}");
            assert!(checked > 0, "{name}: no vectors");
            total += checked;
        }
    }
    println!("SHA-3 ShortMsg + LongMsg vectors passed: {total}");
}

/// NIST SHA3VS §6.2.3 Monte Carlo test: `MD[i] = SHA3(MD[i-1])`, 1,000 iterations per
/// checkpoint, 100 checkpoints.
#[test]
fn sha3_monte_carlo() {
    for bits in [224, 256, 384, 512] {
        let name = format!("SHA3_{bits}Monte.rsp");
        let text = read_vectors(&name);
        let mut seed: Option<Vec<u8>> = None;
        let mut checked = 0;
        for line in parse(&text) {
            match line {
                Line::Header("L", v) => assert_eq!(num(v), bits, "{name}"),
                Line::Field("Seed", v) => seed = Some(hex(v)),
                Line::Field("COUNT", v) => assert_eq!(num(v), checked, "{name}"),
                Line::Field("MD", v) => {
                    let mut md = seed.take().expect("Seed before MD");
                    for _ in 0..1000 {
                        md = sha3(bits, &md);
                    }
                    assert_eq!(md, hex(v), "{name} COUNT={checked}");
                    seed = Some(md);
                    checked += 1;
                }
                _ => {}
            }
        }
        assert_eq!(checked, 100, "{name}");
    }
}

#[test]
fn shake_short_and_long_messages() {
    let mut total = 0;
    for security in [128, 256] {
        for kind in ["ShortMsg", "LongMsg"] {
            let name = format!("SHAKE{security}{kind}.rsp");
            let text = read_vectors(&name);
            let (mut out_bits, mut len, mut msg) = (None, None, None);
            let mut checked = 0;
            for line in parse(&text) {
                match line {
                    Line::Header("Outputlen", v) => out_bits = Some(num(v)),
                    Line::Field("Len", v) => len = Some(num(v)),
                    Line::Field("Msg", v) => msg = Some(hex(v)),
                    Line::Field("Output", v) => {
                        let out_len = out_bits.expect("[Outputlen] header") / 8;
                        let len_bits = len.take().expect("Len before Output");
                        assert_eq!(len_bits % 8, 0, "{name}: bit-oriented vector");
                        let full = msg.take().expect("Msg before Output");
                        let m = &full[..len_bits / 8];
                        let want = hex(v);
                        assert_eq!(want.len(), out_len, "{name}");
                        assert_eq!(shake(security, m, out_len), want, "{name} Len={len_bits}");
                        assert_eq!(
                            shake_streaming(security, m, m.len() / 3, out_len),
                            want,
                            "{name} Len={len_bits} (streaming)"
                        );
                        checked += 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(checked, expected_records(&text, "Output"), "{name}");
            assert!(checked > 0, "{name}: no vectors");
            total += checked;
        }
    }
    println!("SHAKE ShortMsg + LongMsg vectors passed: {total}");
}

#[test]
fn shake_variable_output_lengths() {
    let mut total = 0;
    for security in [128, 256] {
        let name = format!("SHAKE{security}VariableOut.rsp");
        let text = read_vectors(&name);
        let (mut out_bits, mut msg) = (None, None);
        let mut checked = 0;
        for line in parse(&text) {
            match line {
                Line::Field("COUNT", v) => assert_eq!(num(v), checked, "{name}"),
                Line::Field("Outputlen", v) => out_bits = Some(num(v)),
                Line::Field("Msg", v) => msg = Some(hex(v)),
                Line::Field("Output", v) => {
                    let bits = out_bits.take().expect("Outputlen before Output");
                    assert_eq!(bits % 8, 0, "{name}: bit-oriented output");
                    let m = msg.take().expect("Msg before Output");
                    let want = hex(v);
                    assert_eq!(
                        shake(security, &m, bits / 8),
                        want,
                        "{name} COUNT={checked}"
                    );
                    assert_eq!(
                        shake_streaming(security, &m, 5, bits / 8),
                        want,
                        "{name} COUNT={checked} (streaming)"
                    );
                    checked += 1;
                }
                _ => {}
            }
        }
        assert_eq!(checked, expected_records(&text, "Output"), "{name}");
        assert!(checked > 0, "{name}: no vectors");
        total += checked;
    }
    println!("SHAKE VariableOut vectors passed: {total}");
}

/// NIST SHAKEVS §6.3.3 Monte Carlo test. Each step hashes the leftmost 128 bits of the previous
/// output (zero-padded if shorter), and the next output length is derived from the rightmost
/// 16 bits of the current output, so the output length changes on every step.
#[test]
fn shake_monte_carlo() {
    for security in [128, 256] {
        let name = format!("SHAKE{security}Monte.rsp");
        let text = read_vectors(&name);
        let (mut min_bytes, mut max_bytes) = (None, None);
        let mut prev: Option<Vec<u8>> = None;
        let mut out_len = 0usize;
        let mut recorded_bits = None;
        let mut checked = 0;
        for line in parse(&text) {
            match line {
                Line::Header("Minimum Output Length (bits)", v) => min_bytes = Some(num(v) / 8),
                Line::Header("Maximum Output Length (bits)", v) => {
                    max_bytes = Some(num(v) / 8);
                    out_len = num(v) / 8;
                }
                Line::Field("Msg", v) => prev = Some(hex(v)),
                Line::Field("COUNT", v) => assert_eq!(num(v), checked, "{name}"),
                Line::Field("Outputlen", v) => recorded_bits = Some(num(v)),
                Line::Field("Output", v) => {
                    let (min, max) = (min_bytes.unwrap(), max_bytes.unwrap());
                    let range = max - min + 1;
                    let mut output = prev.take().expect("Msg before Output");
                    let mut used_len = 0;
                    for i in 1..=1000 {
                        let mut m = [0u8; 16];
                        let n = output.len().min(16);
                        m[..n].copy_from_slice(&output[..n]);
                        output = shake(security, &m, out_len);
                        if i == 1000 {
                            used_len = out_len;
                        }
                        let tail = u16::from_be_bytes([output[out_len - 2], output[out_len - 1]]);
                        out_len = min + (tail as usize % range);
                    }
                    assert_eq!(
                        Some(used_len * 8),
                        recorded_bits.take(),
                        "{name} COUNT={checked} output length"
                    );
                    assert_eq!(output, hex(v), "{name} COUNT={checked}");
                    prev = Some(output);
                    checked += 1;
                }
                _ => {}
            }
        }
        assert_eq!(checked, 100, "{name}");
    }
}
