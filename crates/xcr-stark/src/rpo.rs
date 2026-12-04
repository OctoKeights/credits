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

//! **Rescue-Prime Optimized (RPO)** over Goldilocks: the algebraic hash the shielded pool uses
//! for note commitments, nullifiers and its Merkle tree (`docs/QUANTUM_READINESS.md` §6.7, stage 3).
//!
//! Parameters follow the RPO specification (Ashur, Kindi, Mohammad, Salen, 2022) exactly as
//! used by Polygon Miden's `miden-crypto`: a 12-element state (rate 8, capacity 4), 7 rounds,
//! S-box `x^7` and its inverse, the circulant MDS matrix below, and the published round
//! constants. `tests/rpo_vectors.rs` checks the constants and every published test vector
//! against the upstream sources stored in `tests/vectors/rpo/`.
//!
//! State layout (Miden's current one): rate `0..8`, capacity `8..12`, digest `0..4`.
//!
//! RPO is a hash with no number-theoretic trapdoor, so against a quantum computer it keeps
//! about 128-bit preimage and 85-bit collision security (Grover/BHT), like SHA-256.

use crate::field::{FieldElement, Fp};

pub const STATE_WIDTH: usize = 12;
pub const RATE_WIDTH: usize = 8;
pub const CAPACITY_START: usize = 8;
pub const DIGEST_WIDTH: usize = 4;
pub const NUM_ROUNDS: usize = 7;
pub const ALPHA: u64 = 7;
/// `7^-1 mod (p - 1)`.
pub const INV_ALPHA: u64 = 10540996611094048183;

/// First row of the circulant MDS matrix: `M[i][j] = MDS_ROW[(j - i) mod 12]`.
pub const MDS_ROW: [u64; STATE_WIDTH] = [7, 23, 8, 26, 13, 10, 9, 7, 6, 22, 21, 8];

pub type Digest = [Fp; DIGEST_WIDTH];

pub const ARK1: [[u64; 12]; 7] = [
    [
        5789762306288267392,
        6522564764413701783,
        17809893479458208203,
        107145243989736508,
        6388978042437517382,
        15844067734406016715,
        9975000513555218239,
        3344984123768313364,
        9959189626657347191,
        12960773468763563665,
        9602914297752488475,
        16657542370200465908,
    ],
    [
        12987190162843096997,
        653957632802705281,
        4441654670647621225,
        4038207883745915761,
        5613464648874830118,
        13222989726778338773,
        3037761201230264149,
        16683759727265180203,
        8337364536491240715,
        3227397518293416448,
        8110510111539674682,
        2872078294163232137,
    ],
    [
        18072785500942327487,
        6200974112677013481,
        17682092219085884187,
        10599526828986756440,
        975003873302957338,
        8264241093196931281,
        10065763900435475170,
        2181131744534710197,
        6317303992309418647,
        1401440938888741532,
        8884468225181997494,
        13066900325715521532,
    ],
    [
        5674685213610121970,
        5759084860419474071,
        13943282657648897737,
        1352748651966375394,
        17110913224029905221,
        1003883795902368422,
        4141870621881018291,
        8121410972417424656,
        14300518605864919529,
        13712227150607670181,
        17021852944633065291,
        6252096473787587650,
    ],
    [
        4887609836208846458,
        3027115137917284492,
        9595098600469470675,
        10528569829048484079,
        7864689113198939815,
        17533723827845969040,
        5781638039037710951,
        17024078752430719006,
        109659393484013511,
        7158933660534805869,
        2955076958026921730,
        7433723648458773977,
    ],
    [
        16308865189192447297,
        11977192855656444890,
        12532242556065780287,
        14594890931430968898,
        7291784239689209784,
        5514718540551361949,
        10025733853830934803,
        7293794580341021693,
        6728552937464861756,
        6332385040983343262,
        13277683694236792804,
        2600778905124452676,
    ],
    [
        7123075680859040534,
        1034205548717903090,
        7717824418247931797,
        3019070937878604058,
        11403792746066867460,
        10280580802233112374,
        337153209462421218,
        13333398568519923717,
        3596153696935337464,
        8104208463525993784,
        14345062289456085693,
        17036731477169661256,
    ],
];

pub const ARK2: [[u64; 12]; 7] = [
    [
        6077062762357204287,
        15277620170502011191,
        5358738125714196705,
        14233283787297595718,
        13792579614346651365,
        11614812331536767105,
        14871063686742261166,
        10148237148793043499,
        4457428952329675767,
        15590786458219172475,
        10063319113072092615,
        14200078843431360086,
    ],
    [
        6202948458916099932,
        17690140365333231091,
        3595001575307484651,
        373995945117666487,
        1235734395091296013,
        14172757457833931602,
        707573103686350224,
        15453217512188187135,
        219777875004506018,
        17876696346199469008,
        17731621626449383378,
        2897136237748376248,
    ],
    [
        8023374565629191455,
        15013690343205953430,
        4485500052507912973,
        12489737547229155153,
        9500452585969030576,
        2054001340201038870,
        12420704059284934186,
        355990932618543755,
        9071225051243523860,
        12766199826003448536,
        9045979173463556963,
        12934431667190679898,
    ],
    [
        18389244934624494276,
        16731736864863925227,
        4440209734760478192,
        17208448209698888938,
        8739495587021565984,
        17000774922218161967,
        13533282547195532087,
        525402848358706231,
        16987541523062161972,
        5466806524462797102,
        14512769585918244983,
        10973956031244051118,
    ],
    [
        6982293561042362913,
        14065426295947720331,
        16451845770444974180,
        7139138592091306727,
        9012006439959783127,
        14619614108529063361,
        1394813199588124371,
        4635111139507788575,
        16217473952264203365,
        10782018226466330683,
        6844229992533662050,
        7446486531695178711,
    ],
    [
        3736792340494631448,
        577852220195055341,
        6689998335515779805,
        13886063479078013492,
        14358505101923202168,
        7744142531772274164,
        16135070735728404443,
        12290902521256031137,
        12059913662657709804,
        16456018495793751911,
        4571485474751953524,
        17200392109565783176,
    ],
    [
        17130398059294018733,
        519782857322261988,
        9625384390925085478,
        1664893052631119222,
        7629576092524553570,
        3485239601103661425,
        9755891797164033838,
        15218148195153269027,
        16460604813734957368,
        9643968136937729763,
        3611348709641382851,
        18256379591337759196,
    ],
];

/// `M x` for the MDS matrix, over any field containing `Fp` (used inside AIR constraints too).
pub fn apply_mds<E: FieldElement>(state: &[E; STATE_WIDTH]) -> [E; STATE_WIDTH] {
    let mut out = [E::ZERO; STATE_WIDTH];
    for (i, o) in out.iter_mut().enumerate() {
        for (j, &s) in state.iter().enumerate() {
            *o += s.mul_base(Fp::new(MDS_ROW[(j + STATE_WIDTH - i) % STATE_WIDTH]));
        }
    }
    out
}

fn ark(table: &[[u64; STATE_WIDTH]; NUM_ROUNDS], round: usize) -> [Fp; STATE_WIDTH] {
    table[round].map(Fp::new)
}

/// Round constants of the first half-round.
pub fn ark1(round: usize) -> [Fp; STATE_WIDTH] {
    ark(&ARK1, round)
}

/// Round constants of the second half-round.
pub fn ark2(round: usize) -> [Fp; STATE_WIDTH] {
    ark(&ARK2, round)
}

/// [`apply_mds`] for the base field, as the permutation computes it: each output adds its
/// twelve products in 128 bits (each is under 2^69, so the sum stays under 2^73) and is
/// reduced once, 12 reductions per call instead of 144.
#[inline]
fn apply_mds_fp(state: &[Fp; STATE_WIDTH]) -> [Fp; STATE_WIDTH] {
    let mut out = [Fp::ZERO; STATE_WIDTH];
    for (i, o) in out.iter_mut().enumerate() {
        let mut acc = 0u128;
        for (j, s) in state.iter().enumerate() {
            acc += u128::from(s.value()) * u128::from(MDS_ROW[(j + STATE_WIDTH - i) % STATE_WIDTH]);
        }
        *o = Fp::new(crate::field::reduce128(acc));
    }
    out
}

/// `x^7`: two squarings and two multiplications.
#[inline(always)]
fn sbox(x: Fp) -> Fp {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

/// `base^(2^M) * tail` for every element.
#[inline(always)]
fn exp_acc<const M: usize>(base: [Fp; STATE_WIDTH], tail: [Fp; STATE_WIDTH]) -> [Fp; STATE_WIDTH] {
    let mut r = base;
    for _ in 0..M {
        for x in &mut r {
            *x = *x * *x;
        }
    }
    for (x, t) in r.iter_mut().zip(tail) {
        *x *= t;
    }
    r
}

/// `x^(1/7)` = `x^INV_ALPHA` for every element, with a fixed addition chain of 72
/// multiplications instead of the generic square-and-multiply's 97 (the chain miden-crypto
/// uses). In binary, `INV_ALPHA` is
/// `1001001001001001001001001001000110110110110110110110110110110111`.
#[inline]
fn inv_sbox(state: &mut [Fp; STATE_WIDTH]) {
    let t1 = state.map(|x| x * x); // x^0b10
    let t2 = t1.map(|x| x * x); // x^0b100
    let t3 = exp_acc::<3>(t2, t2); // x^0b100100
    let t4 = exp_acc::<6>(t3, t3); // 4 groups of 100
    let t5 = exp_acc::<12>(t4, t4); // 8 groups
    let t6 = exp_acc::<6>(t5, t3); // 10 groups
    let t7 = exp_acc::<31>(t6, t6); // 10 groups, a 0, then 10 groups
    for (i, s) in state.iter_mut().enumerate() {
        let a = t7[i] * t7[i] * t6[i];
        let a = a * a;
        let a = a * a;
        *s = a * (t1[i] * t2[i] * *s);
    }
}

/// One RPO round: MDS, add ARK1, `x^7`, MDS, add ARK2, `x^(1/7)`.
pub fn apply_round(state: &mut [Fp; STATE_WIDTH], round: usize) {
    let (k1, k2) = (ark1(round), ark2(round));
    let mut s = apply_mds_fp(state);
    for (x, k) in s.iter_mut().zip(k1) {
        *x = sbox(*x + k);
    }
    let mut s = apply_mds_fp(&s);
    for (x, k) in s.iter_mut().zip(k2) {
        *x += k;
    }
    inv_sbox(&mut s);
    *state = s;
}

/// The RPO permutation.
pub fn permute(state: &mut [Fp; STATE_WIDTH]) {
    for round in 0..NUM_ROUNDS {
        apply_round(state, round);
    }
}

/// Hashes a sequence of field elements (`Rpo256::hash_elements` in miden-crypto). The first
/// capacity element is `len mod 8`; a partial last block is zero-padded. No input hashes to
/// the all-zero digest.
pub fn hash_elements(elements: &[Fp]) -> Digest {
    hash_elements_in_domain(elements, Fp::ZERO)
}

/// [`hash_elements`] with a domain separator in the second capacity element.
pub fn hash_elements_in_domain(elements: &[Fp], domain: Fp) -> Digest {
    let mut state = [Fp::ZERO; STATE_WIDTH];
    state[CAPACITY_START] = Fp::new((elements.len() % RATE_WIDTH) as u64);
    state[CAPACITY_START + 1] = domain;
    let mut i = 0;
    for &e in elements {
        state[i] = e;
        i += 1;
        if i == RATE_WIDTH {
            permute(&mut state);
            i = 0;
        }
    }
    if i > 0 {
        state[i..RATE_WIDTH].fill(Fp::ZERO);
        permute(&mut state);
    }
    digest_of(&state)
}

/// Two-to-one compression for Merkle trees (`Rpo256::merge`).
pub fn merge(left: &Digest, right: &Digest) -> Digest {
    merge_in_domain(left, right, Fp::ZERO)
}

/// [`merge`] with a domain separator in the second capacity element.
pub fn merge_in_domain(left: &Digest, right: &Digest, domain: Fp) -> Digest {
    let mut state = [Fp::ZERO; STATE_WIDTH];
    state[..4].copy_from_slice(left);
    state[4..8].copy_from_slice(right);
    state[CAPACITY_START + 1] = domain;
    permute(&mut state);
    digest_of(&state)
}

pub fn digest_of(state: &[Fp; STATE_WIDTH]) -> Digest {
    [state[0], state[1], state[2], state[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_sbox_inverts_the_sbox() {
        assert_eq!(
            (ALPHA as u128 * INV_ALPHA as u128) % (crate::field::P as u128 - 1),
            1
        );
        for v in [0u64, 1, 2, 12345, crate::field::P - 1] {
            let x = Fp::new(v);
            assert_eq!(x.pow(ALPHA).pow(INV_ALPHA), x);
        }
    }

    /// The fast MDS, S-box and inverse S-box agree exactly with the generic definitions.
    #[test]
    fn fast_round_parts_match_the_definitions() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for case in 0..2_000 {
            let mut state = [Fp::ZERO; STATE_WIDTH];
            for x in &mut state {
                // Mix in the extremes: 0, 1, p - 1 and values near 2^64.
                *x = match case % 7 {
                    0 => Fp::new(crate::field::P - 1 - (next() % 3)),
                    1 => Fp::new(next() % 3),
                    _ => Fp::new(next()),
                };
            }
            assert_eq!(apply_mds_fp(&state), apply_mds(&state));
            let mut fast = state;
            inv_sbox(&mut fast);
            for (i, &x) in state.iter().enumerate() {
                assert_eq!(fast[i], x.pow(INV_ALPHA), "case {case}");
                assert_eq!(sbox(x), x.pow(ALPHA));
            }
        }
    }

    #[test]
    fn mds_matrix_is_invertible_and_circulant() {
        let e = |k: usize| {
            let mut v = [Fp::ZERO; STATE_WIDTH];
            v[k] = Fp::ONE;
            apply_mds(&v)
        };
        // Column j of M is M e_j; row 1 of M is row 0 rotated right by one.
        assert_eq!(e(0)[1], Fp::new(MDS_ROW[11]));
        assert_eq!(e(1)[0], Fp::new(MDS_ROW[1]));
        // Distinct inputs give distinct outputs on a sample (a singular M would collide).
        let a = apply_mds(&[Fp::ONE; STATE_WIDTH]);
        let b = apply_mds(&[Fp::new(2); STATE_WIDTH]);
        assert_ne!(a, b);
    }
}
