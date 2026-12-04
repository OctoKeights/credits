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

//! Checks our RPO against the published sources in `tests/vectors/rpo/`, stored byte for byte:
//! miden-crypto's Rust implementation (constants, MDS, sponge rules, 19 test vectors) and its
//! independent Python reference (its own copy of the constants, MDS row and expected digests).

use xcr_crypto::sha256;
use xcr_stark::Fp;
use xcr_stark::rpo::{
    ARK1, ARK2, MDS_ROW, STATE_WIDTH, apply_mds, hash_elements, hash_elements_in_domain, merge,
    merge_in_domain,
};

const RESCUE_MOD: &str = include_str!("vectors/rpo/rescue_mod.rs.txt");
const MDS_MOD: &str = include_str!("vectors/rpo/mds_mod.rs.txt");
const RPO_TESTS: &str = include_str!("vectors/rpo/rpo_tests.rs.txt");
const SPONGE_MOD: &str = include_str!("vectors/rpo/sponge_mod.rs.txt");
const PY_REFERENCE: &str = include_str!("vectors/rpo/generate_test_vectors.py.txt");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every decimal number in `s`, in order.
fn numbers(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|t| !t.is_empty())
        .map(|t| t.parse().unwrap())
        .collect()
}

/// The numbers inside `Felt::new_unchecked(..)` between `start` and the next `end`.
fn felts_between(src: &str, start: &str, end: &str) -> Vec<u64> {
    let body = src.split(start).nth(1).unwrap().split(end).next().unwrap();
    body.split("new_unchecked(")
        .skip(1)
        .map(|t| t.split(')').next().unwrap().parse().unwrap())
        .collect()
}

fn flat(table: &[[u64; STATE_WIDTH]; 7]) -> Vec<u64> {
    table.iter().flatten().copied().collect()
}

#[test]
fn stored_sources_are_unmodified() {
    for (name, body, sum) in [
        (
            "rescue_mod.rs.txt",
            RESCUE_MOD,
            "2e7d4d2a6785c9e226c043850e77b2d0818f6d24dd5f01a28478d3bd8f67247b",
        ),
        (
            "mds_mod.rs.txt",
            MDS_MOD,
            "db5794ef3e88803577cdfe14867a380fd3b0be4ab463289ac29a6f5e731dff99",
        ),
        (
            "rpo_tests.rs.txt",
            RPO_TESTS,
            "358fa2e124299f7acad68eb4d6d808abc94a090ad4d9db37a424a3fac046f7fa",
        ),
        (
            "sponge_mod.rs.txt",
            SPONGE_MOD,
            "5242cf0ec9234bd21cce9c3a07cddd88671d2e3a884c89dc597026292b6ba88a",
        ),
        (
            "generate_test_vectors.py.txt",
            PY_REFERENCE,
            "b2b84cae799854536902fadfe51c1a828b9033da3fb75cf15a5f9ada7b779485",
        ),
    ] {
        assert_eq!(hex(&sha256(body.as_bytes())), sum, "{name} changed");
    }
}

#[test]
fn constants_match_both_upstream_sources() {
    // Rust implementation.
    let rust_ark1 = felts_between(RESCUE_MOD, "const ARK1", "\n];");
    let rust_ark2 = felts_between(RESCUE_MOD, "const ARK2", "\n];");
    assert_eq!(rust_ark1, flat(&ARK1));
    assert_eq!(rust_ark2, flat(&ARK2));
    let mds = felts_between(MDS_MOD, "pub const MDS", "\n];");
    assert_eq!(mds.len(), STATE_WIDTH * STATE_WIDTH);
    // Our matrix-vector product reproduces every entry of their full matrix.
    for j in 0..STATE_WIDTH {
        let mut e = [Fp::ZERO; STATE_WIDTH];
        e[j] = Fp::ONE;
        let col = apply_mds(&e);
        for i in 0..STATE_WIDTH {
            assert_eq!(col[i].value(), mds[i * STATE_WIDTH + j], "MDS[{i}][{j}]");
        }
    }

    // Independent Python reference.
    let py_ark = |name: &str| {
        let body = PY_REFERENCE
            .split(&format!("{name} = ["))
            .nth(1)
            .unwrap()
            .split("\n]\n")
            .next()
            .unwrap();
        numbers(body)
    };
    assert_eq!(py_ark("ARK1"), flat(&ARK1));
    assert_eq!(py_ark("ARK2"), flat(&ARK2));
    let py_mds = numbers(
        PY_REFERENCE
            .split("MDS_ROW = [")
            .nth(1)
            .unwrap()
            .split(']')
            .next()
            .unwrap(),
    );
    assert_eq!(py_mds, MDS_ROW);
    // Both agree on rate 0..8, capacity 8..12 and digest 0..4.
    assert!(SPONGE_MOD.contains("RATE_RANGE: Range<usize> = 0..8;"));
    assert!(SPONGE_MOD.contains("CAPACITY_RANGE: Range<usize> = 8..12;"));
    assert!(SPONGE_MOD.contains("DIGEST_RANGE: Range<usize> = 0..4;"));
}

#[test]
fn all_published_hash_vectors_match() {
    // miden-crypto's `EXPECTED`: hash_elements([0]), hash_elements([0, 1]), ... [0..=18].
    let rust_expected = felts_between(RPO_TESTS, "const EXPECTED: [Word; 19] = [", "\n];");
    assert_eq!(rust_expected.len(), 19 * 4);
    // The Python reference's own copy of the expected digests.
    let py_expected = numbers(
        PY_REFERENCE
            .split("expected = [")
            .nth(1)
            .unwrap()
            .split("\n    ]\n")
            .next()
            .unwrap(),
    );
    assert_eq!(py_expected, rust_expected);

    let elements: Vec<Fp> = (0..19).map(Fp::new).collect();
    for i in 0..19 {
        let got = hash_elements(&elements[..=i]).map(Fp::value);
        assert_eq!(
            got.as_slice(),
            &rust_expected[i * 4..i * 4 + 4],
            "vector {i}"
        );
    }
}

#[test]
fn sponge_properties_from_the_upstream_tests() {
    let e: Vec<Fp> = (1..=16).map(Fp::new).collect();
    // hash_elements of 8 elements equals merge of the two halves.
    let left = [e[0], e[1], e[2], e[3]];
    let right = [e[4], e[5], e[6], e[7]];
    assert_eq!(hash_elements(&e[..8]), merge(&left, &right));
    // The empty input hashes to zero; zero padding is distinguished by the length tag.
    assert_eq!(hash_elements(&[]), [Fp::ZERO; 4]);
    assert_ne!(
        hash_elements(&e[..2]),
        hash_elements(&[e[0], e[1], Fp::ZERO])
    );
    // Domain 0 is the plain hash; another domain differs.
    assert_eq!(hash_elements_in_domain(&e, Fp::ZERO), hash_elements(&e));
    assert_ne!(hash_elements_in_domain(&e, Fp::ONE), hash_elements(&e));
    assert_eq!(
        merge_in_domain(&left, &right, Fp::ZERO),
        merge(&left, &right)
    );
    assert_ne!(
        merge_in_domain(&left, &right, Fp::ONE),
        merge(&left, &right)
    );
}
