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

//! **Logarithmic Inner-Product Bulletproofs (`BulletproofRange64`)** over Curve25519
//! (Bünz, Bootle, Boneh, Poelstra, Wuille, Maxwell — IEEE S&P 2018).
//!
//! Compresses a full **64-bit** zero-knowledge range proof (`v in [0, 2^64)`) from `8,192 B`
//! (`O(n)` bit commitments) down to **672 bytes** (`O(log2 n)` = 6 recursive Inner-Product folding
//! rounds: `4` header points + `3` polynomial scalars + `12` `L/R` points + `2` final scalars).
//!
//! Accelerated with precomputed `OnceLock` 4-bit generator tables, deferred scalar weight folding,
//! Montgomery batch scalar inversion, zero-inversion complement folding (`s_i^-1 == s_{(n-1)^i}`),
//! and single-pass Straus shared-doubling Multi-Scalar Multiplication.

use std::hint::black_box;
use std::sync::OnceLock;

use xcr_crypto::{EdwardsPoint, PrecomputedPointTable, Scalar, domain_hash};
use xcr_types::Amount;

use crate::PedersenCommitment;

const MAX_BP_BITS: usize = 64;
const MAX_BP_ROUNDS: usize = 6;

#[inline]
fn ct_select_scalar(a: &Scalar, b: &Scalar, choice: u64) -> Scalar {
    let mask = ((choice & 1) as u8).wrapping_neg();
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a.0[i] ^ (mask & (a.0[i] ^ b.0[i]));
    }
    Scalar(black_box(out))
}

#[inline]
fn zeroize_scalar(s: &mut Scalar) {
    s.0.fill(0);
    black_box(&mut s.0);
}

#[inline]
fn zeroize_scalars(slice: &mut [Scalar]) {
    for s in slice {
        zeroize_scalar(s);
    }
}

struct ProverSecrets {
    gamma: Scalar,
    alpha: Scalar,
    rho: Scalar,
    tau1: Scalar,
    tau2: Scalar,
    tau_x: Scalar,
    mu: Scalar,
    a_l: [Scalar; MAX_BP_BITS],
    a_r: [Scalar; MAX_BP_BITS],
    s_l: [Scalar; MAX_BP_BITS],
    s_r: [Scalar; MAX_BP_BITS],
    l0: [Scalar; MAX_BP_BITS],
    r0: [Scalar; MAX_BP_BITS],
    r1: [Scalar; MAX_BP_BITS],
    l_eval: [Scalar; MAX_BP_BITS],
    r_eval: [Scalar; MAX_BP_BITS],
}

impl ProverSecrets {
    fn new(gamma: Scalar) -> Self {
        Self {
            gamma,
            alpha: Scalar::ZERO,
            rho: Scalar::ZERO,
            tau1: Scalar::ZERO,
            tau2: Scalar::ZERO,
            tau_x: Scalar::ZERO,
            mu: Scalar::ZERO,
            a_l: [Scalar::ZERO; MAX_BP_BITS],
            a_r: [Scalar::ZERO; MAX_BP_BITS],
            s_l: [Scalar::ZERO; MAX_BP_BITS],
            s_r: [Scalar::ZERO; MAX_BP_BITS],
            l0: [Scalar::ZERO; MAX_BP_BITS],
            r0: [Scalar::ZERO; MAX_BP_BITS],
            r1: [Scalar::ZERO; MAX_BP_BITS],
            l_eval: [Scalar::ZERO; MAX_BP_BITS],
            r_eval: [Scalar::ZERO; MAX_BP_BITS],
        }
    }
}

impl Drop for ProverSecrets {
    fn drop(&mut self) {
        zeroize_scalar(&mut self.gamma);
        zeroize_scalar(&mut self.alpha);
        zeroize_scalar(&mut self.rho);
        zeroize_scalar(&mut self.tau1);
        zeroize_scalar(&mut self.tau2);
        zeroize_scalar(&mut self.tau_x);
        zeroize_scalar(&mut self.mu);
        zeroize_scalars(&mut self.a_l);
        zeroize_scalars(&mut self.a_r);
        zeroize_scalars(&mut self.s_l);
        zeroize_scalars(&mut self.s_r);
        zeroize_scalars(&mut self.l0);
        zeroize_scalars(&mut self.r0);
        zeroize_scalars(&mut self.r1);
        zeroize_scalars(&mut self.l_eval);
        zeroize_scalars(&mut self.r_eval);
    }
}

const TWO_POWS_64: [Scalar; MAX_BP_BITS] = {
    let mut arr = [Scalar::ZERO; MAX_BP_BITS];
    let mut i = 0usize;
    while i < MAX_BP_BITS {
        arr[i] = Scalar::from_u64(1u64 << i);
        i += 1;
    }
    arr
};

struct BulletproofGenerators {
    g_vec: [EdwardsPoint; MAX_BP_BITS],
    neg_h_vec: [EdwardsPoint; MAX_BP_BITS],
    g_tables: [PrecomputedPointTable; MAX_BP_BITS],
    h_tables: [PrecomputedPointTable; MAX_BP_BITS],
    u_table: PrecomputedPointTable,
}

static BP_GENS: OnceLock<BulletproofGenerators> = OnceLock::new();

fn bp_generators() -> &'static BulletproofGenerators {
    BP_GENS.get_or_init(|| {
        let id_tbl = PrecomputedPointTable([EdwardsPoint::identity(); 16]);
        let mut g_vec = [EdwardsPoint::identity(); MAX_BP_BITS];
        let mut neg_h_vec = [EdwardsPoint::identity(); MAX_BP_BITS];
        let mut g_tables = [id_tbl; MAX_BP_BITS];
        let mut h_tables = [id_tbl; MAX_BP_BITS];
        for i in 0..MAX_BP_BITS {
            let g_i = hash_to_prime_point("XCR.BP.G_VEC.V1", i as u32);
            let h_i = hash_to_prime_point("XCR.BP.H_VEC.V1", i as u32);
            g_vec[i] = g_i;
            neg_h_vec[i] = -h_i;
            g_tables[i] = PrecomputedPointTable::new(&g_i);
            h_tables[i] = PrecomputedPointTable::new(&h_i);
        }
        let u_ipa = hash_to_prime_point("XCR.BP.U_IPA.V1", 0);
        let u_table = PrecomputedPointTable::new(&u_ipa);
        BulletproofGenerators {
            g_vec,
            neg_h_vec,
            g_tables,
            h_tables,
            u_table,
        }
    })
}

fn hash_to_prime_point(domain: &str, index: u32) -> EdwardsPoint {
    for ctr in 0u32..512 {
        let candidate = domain_hash(domain, &[&index.to_le_bytes(), &ctr.to_le_bytes()]).0;
        if let Some(pt) = EdwardsPoint::from_bytes(&candidate) {
            let prime_pt = pt.double().double().double();
            if prime_pt != EdwardsPoint::identity() {
                return prime_pt;
            }
        }
    }
    unreachable!("Hash-to-curve finds prime-order Edwards point within 512 tries")
}

/// Logarithmic Inner-Product Argument (`2 * log2(n)` curve points + `2` final scalars).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnerProductProof {
    pub l_vec: Vec<[u8; 32]>,
    pub r_vec: Vec<[u8; 32]>,
    pub a: Scalar,
    pub b: Scalar,
}

impl InnerProductProof {
    /// Recursive `O(log2 n)` prover for `P = <a, G> + <b, H> + <a, b> * U` accelerated via Straus MSM.
    pub fn prove(
        mut g: Vec<EdwardsPoint>,
        mut h: Vec<EdwardsPoint>,
        u_pt: &EdwardsPoint,
        mut a: Vec<Scalar>,
        mut b: Vec<Scalar>,
        mut transcript_seed: [u8; 32],
    ) -> Self {
        let mut n = a.len();
        assert!(n.is_power_of_two() && g.len() == n && h.len() == n && b.len() == n);

        let rounds = n.trailing_zeros() as usize;
        let mut l_vec = Vec::with_capacity(rounds);
        let mut r_vec = Vec::with_capacity(rounds);
        let u_tbl = PrecomputedPointTable::new(u_pt);

        while n > 1 {
            let half = n / 2;
            let (a_l, a_r) = a.split_at(half);
            let (b_l, b_r) = b.split_at(half);
            let (g_l, g_r) = g.split_at(half);
            let (h_l, h_r) = h.split_at(half);

            let c_l = inner_product(a_l, b_r);
            let c_r = inner_product(a_r, b_l);

            let mut l_terms = Vec::with_capacity(2 * half);
            let mut r_terms = Vec::with_capacity(2 * half);
            for i in 0..half {
                l_terms.push((a_l[i], g_r[i]));
                l_terms.push((b_r[i], h_l[i]));
                r_terms.push((a_r[i], g_l[i]));
                r_terms.push((b_l[i], h_r[i]));
            }
            let l_pt =
                EdwardsPoint::vartime_multiscalar_mul_with_tables(&[(c_l, &u_tbl)], &l_terms);
            let r_pt =
                EdwardsPoint::vartime_multiscalar_mul_with_tables(&[(c_r, &u_tbl)], &r_terms);

            let lr_bytes = EdwardsPoint::batch_to_bytes(&[l_pt, r_pt]);
            let l_bytes = lr_bytes[0];
            let r_bytes = lr_bytes[1];
            l_vec.push(l_bytes);
            r_vec.push(r_bytes);

            let mut u_chal = Scalar::hash_from_parts(
                "XCR.BP.IPA_ROUND.V1",
                &[&transcript_seed, &l_bytes, &r_bytes],
            );
            if u_chal == Scalar::ZERO {
                u_chal = Scalar::from_u64(1);
            }
            transcript_seed = u_chal.0;
            let u_inv = u_chal.invert().expect("non-zero Fiat-Shamir challenge");

            let mut next_a = Vec::with_capacity(half);
            let mut next_b = Vec::with_capacity(half);
            let mut next_g = Vec::with_capacity(half);
            let mut next_h = Vec::with_capacity(half);

            for i in 0..half {
                next_a.push((u_chal * a_l[i]) + (u_inv * a_r[i]));
                next_b.push((u_inv * b_l[i]) + (u_chal * b_r[i]));
                next_g.push(EdwardsPoint::vartime_multiscalar_mul_with_tables(
                    &[],
                    &[(u_inv, g_l[i]), (u_chal, g_r[i])],
                ));
                next_h.push(EdwardsPoint::vartime_multiscalar_mul_with_tables(
                    &[],
                    &[(u_chal, h_l[i]), (u_inv, h_r[i])],
                ));
            }

            a = next_a;
            b = next_b;
            g = next_g;
            h = next_h;
            n = half;
        }

        let final_a = a[0];
        let final_b = b[0];
        zeroize_scalars(&mut a);
        zeroize_scalars(&mut b);
        Self {
            l_vec,
            r_vec,
            a: final_a,
            b: final_b,
        }
    }

    /// Standalone verifier checking `P + sum(u_j^2 L_j + u_j^-2 R_j) == a*G_final + b*H_final + (a*b)*U`.
    pub fn verify(
        &self,
        g: &[EdwardsPoint],
        h: &[EdwardsPoint],
        u_pt: &EdwardsPoint,
        p_pt: &EdwardsPoint,
        mut transcript_seed: [u8; 32],
    ) -> bool {
        let n = g.len();
        if !n.is_power_of_two() || h.len() != n {
            return false;
        }
        let rounds = n.trailing_zeros() as usize;
        if self.l_vec.len() != rounds || self.r_vec.len() != rounds {
            return false;
        }
        if !u_pt.is_torsion_free() || !p_pt.is_torsion_free() {
            return false;
        }

        if n <= MAX_BP_BITS {
            let mut challenges = [Scalar::ZERO; MAX_BP_ROUNDS];
            let mut inv_challenges = [Scalar::ZERO; MAX_BP_ROUNDS];
            let mut l_pts = [EdwardsPoint::identity(); MAX_BP_ROUNDS];
            let mut r_pts = [EdwardsPoint::identity(); MAX_BP_ROUNDS];

            for round in 0..rounds {
                let Some(l_pt) = EdwardsPoint::from_bytes_torsion_free(&self.l_vec[round]) else {
                    return false;
                };
                let Some(r_pt) = EdwardsPoint::from_bytes_torsion_free(&self.r_vec[round]) else {
                    return false;
                };
                let mut u_chal = Scalar::hash_from_parts(
                    "XCR.BP.IPA_ROUND.V1",
                    &[&transcript_seed, &self.l_vec[round], &self.r_vec[round]],
                );
                if u_chal == Scalar::ZERO {
                    u_chal = Scalar::from_u64(1);
                }
                transcript_seed = u_chal.0;
                l_pts[round] = l_pt;
                r_pts[round] = r_pt;
                challenges[round] = u_chal;
                inv_challenges[round] = u_chal;
            }
            if Scalar::batch_invert(&mut inv_challenges[..rounds]).is_none() {
                return false;
            }

            let mut s_weights = [Scalar::ZERO; MAX_BP_BITS];
            fill_s_weights(
                &mut s_weights[..n],
                rounds,
                &challenges[..rounds],
                &inv_challenges[..rounds],
            );

            let mut dyn_pts = Vec::with_capacity(2 + 2 * rounds + 2 * n);
            dyn_pts.push((Scalar::from_u64(1), *p_pt));
            for round in 0..rounds {
                dyn_pts.push((challenges[round].square(), l_pts[round]));
                dyn_pts.push((inv_challenges[round].square(), r_pts[round]));
            }
            for i in 0..n {
                let s_inv = s_weights[(n - 1) ^ i];
                dyn_pts.push((-(self.a * s_weights[i]), g[i]));
                dyn_pts.push((-(self.b * s_inv), h[i]));
            }
            dyn_pts.push((-(self.a * self.b), *u_pt));

            return EdwardsPoint::vartime_multiscalar_mul_with_tables(&[], &dyn_pts)
                == EdwardsPoint::identity();
        }

        let mut challenges = Vec::with_capacity(rounds);
        let mut l_pts = Vec::with_capacity(rounds);
        let mut r_pts = Vec::with_capacity(rounds);
        for round in 0..rounds {
            let Some(l_pt) = EdwardsPoint::from_bytes_torsion_free(&self.l_vec[round]) else {
                return false;
            };
            let Some(r_pt) = EdwardsPoint::from_bytes_torsion_free(&self.r_vec[round]) else {
                return false;
            };
            let mut u_chal = Scalar::hash_from_parts(
                "XCR.BP.IPA_ROUND.V1",
                &[&transcript_seed, &self.l_vec[round], &self.r_vec[round]],
            );
            if u_chal == Scalar::ZERO {
                u_chal = Scalar::from_u64(1);
            }
            transcript_seed = u_chal.0;
            l_pts.push(l_pt);
            r_pts.push(r_pt);
            challenges.push(u_chal);
        }
        let mut inv_challenges = challenges.clone();
        if Scalar::batch_invert(&mut inv_challenges).is_none() {
            return false;
        }

        let mut dyn_pts = Vec::with_capacity(2 + 2 * rounds + 2 * n);
        dyn_pts.push((Scalar::from_u64(1), *p_pt));
        for round in 0..rounds {
            dyn_pts.push((challenges[round].square(), l_pts[round]));
            dyn_pts.push((inv_challenges[round].square(), r_pts[round]));
        }

        let mut s_weights = vec![Scalar::ZERO; n];
        fill_s_weights(&mut s_weights, rounds, &challenges, &inv_challenges);
        for i in 0..n {
            let s_inv = s_weights[(n - 1) ^ i];
            dyn_pts.push((-(self.a * s_weights[i]), g[i]));
            dyn_pts.push((-(self.b * s_inv), h[i]));
        }
        dyn_pts.push((-(self.a * self.b), *u_pt));

        EdwardsPoint::vartime_multiscalar_mul_with_tables(&[], &dyn_pts) == EdwardsPoint::identity()
    }
}

fn fill_s_weights(
    s_weights: &mut [Scalar],
    rounds: usize,
    challenges: &[Scalar],
    inv_challenges: &[Scalar],
) {
    let n = s_weights.len();
    // Compute all `n` subset products in `n - 1` scalar multiplications instead of `n * log2(n)`!
    let mut root_inv = Scalar::from_u64(1);
    for &u_inv in inv_challenges {
        root_inv = root_inv * u_inv;
    }
    s_weights[0] = root_inv;
    for (round_idx, &u_c) in challenges.iter().enumerate().take(rounds) {
        let bit_pos = rounds - 1 - round_idx;
        let step = 1usize << bit_pos;
        let ratio = u_c.square(); // u_j / u_j^-1 = u_j^2
        for mask in 0..n {
            if (mask & step) != 0 {
                s_weights[mask] = s_weights[mask ^ step] * ratio;
            }
        }
    }
}

/// Deferred-weight Inner-Product prover over cached `BP_GENS` fixed tables (`g_tables`, `h_tables`, `u_table`).
/// Eliminates all 64 `h_prime` EC scalar multiplications and all 126 intermediate point-folding MSMs
/// while producing 100% bit-for-bit identical `(l_vec, r_vec, a, b)` output!
fn prove_ipa_deferred(
    gens: &BulletproofGenerators,
    bit_width: usize,
    w_chal: Scalar,
    y_inv: Scalar,
    l_eval: &[Scalar],
    r_eval: &[Scalar],
) -> InnerProductProof {
    let rounds = bit_width.trailing_zeros() as usize;
    let mut l_vec = Vec::with_capacity(rounds);
    let mut r_vec = Vec::with_capacity(rounds);

    let mut a = [Scalar::ZERO; MAX_BP_BITS];
    let mut b = [Scalar::ZERO; MAX_BP_BITS];
    a[..bit_width].copy_from_slice(&l_eval[..bit_width]);
    b[..bit_width].copy_from_slice(&r_eval[..bit_width]);

    let one = Scalar::from_u64(1);
    let mut g_w = [one; MAX_BP_BITS];
    let mut h_w = [Scalar::ZERO; MAX_BP_BITS];
    fill_powers(&mut h_w[..bit_width], y_inv);

    let mut m = bit_width;
    let mut transcript_seed = w_chal.0;

    while m > 1 {
        let half = m / 2;
        let (a_l, a_r) = a[..m].split_at(half);
        let (b_l, b_r) = b[..m].split_at(half);

        let c_l = inner_product(a_l, b_r);
        let c_r = inner_product(a_r, b_l);

        let mut l_fixed: [(Scalar, &PrecomputedPointTable); 1 + MAX_BP_BITS] =
            [(Scalar::ZERO, &gens.u_table); 1 + MAX_BP_BITS];
        let mut r_fixed: [(Scalar, &PrecomputedPointTable); 1 + MAX_BP_BITS] =
            [(Scalar::ZERO, &gens.u_table); 1 + MAX_BP_BITS];

        l_fixed[0] = (c_l * w_chal, &gens.u_table);
        r_fixed[0] = (c_r * w_chal, &gens.u_table);

        let idx_mask = half - 1;
        for k in 0..bit_width {
            let sub_i = k & idx_mask;
            if (k & half) == 0 {
                l_fixed[1 + k] = (b_r[sub_i] * h_w[k], &gens.h_tables[k]);
                r_fixed[1 + k] = (a_r[sub_i] * g_w[k], &gens.g_tables[k]);
            } else {
                l_fixed[1 + k] = (a_l[sub_i] * g_w[k], &gens.g_tables[k]);
                r_fixed[1 + k] = (b_l[sub_i] * h_w[k], &gens.h_tables[k]);
            }
        }

        let term_count = 1 + bit_width;
        let l_pt = EdwardsPoint::vartime_multiscalar_mul_with_tables(&l_fixed[..term_count], &[]);
        let r_pt = EdwardsPoint::vartime_multiscalar_mul_with_tables(&r_fixed[..term_count], &[]);
        let lr_bytes = EdwardsPoint::batch_to_bytes(&[l_pt, r_pt]);
        let l_bytes = lr_bytes[0];
        let r_bytes = lr_bytes[1];
        l_vec.push(l_bytes);
        r_vec.push(r_bytes);

        let mut u_chal = Scalar::hash_from_parts(
            "XCR.BP.IPA_ROUND.V1",
            &[&transcript_seed, &l_bytes, &r_bytes],
        );
        if u_chal == Scalar::ZERO {
            u_chal = one;
        }
        transcript_seed = u_chal.0;
        let u_inv = u_chal.invert().expect("non-zero Fiat-Shamir challenge");

        for i in 0..half {
            let al = a[i];
            let ar = a[half + i];
            let bl = b[i];
            let br = b[half + i];
            a[i] = (u_chal * al) + (u_inv * ar);
            b[i] = (u_inv * bl) + (u_chal * br);
        }

        for (k, (gw_slot, hw_slot)) in g_w[..bit_width]
            .iter_mut()
            .zip(h_w[..bit_width].iter_mut())
            .enumerate()
        {
            if (k & half) == 0 {
                *gw_slot = *gw_slot * u_inv;
                *hw_slot = *hw_slot * u_chal;
            } else {
                *gw_slot = *gw_slot * u_chal;
                *hw_slot = *hw_slot * u_inv;
            }
        }

        m = half;
    }

    let final_a = a[0];
    let final_b = b[0];
    zeroize_scalars(&mut a);
    zeroize_scalars(&mut b);
    InnerProductProof {
        l_vec,
        r_vec,
        a: final_a,
        b: final_b,
    }
}

/// Logarithmic **Bulletproofs Range Proof** (`672 bytes` for `bit_width = 64`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulletproofRange64 {
    pub a_commit: [u8; 32],
    pub s_commit: [u8; 32],
    pub t1_commit: [u8; 32],
    pub t2_commit: [u8; 32],
    pub tau_x: Scalar,
    pub mu: Scalar,
    pub t_hat: Scalar,
    pub ipa: InnerProductProof,
}

impl BulletproofRange64 {
    /// Exact serialized byte length for a 64-bit Bulletproof (`672 bytes`).
    pub const SERIALIZED_SIZE_64BIT: usize = 672;

    /// Proves `amount in [0, 2^bit_width)` for `bit_width in {8, 16, 32, 64}`.
    pub fn prove(
        amount: Amount,
        gamma_blinding: Scalar,
        bit_width: usize,
        entropy_seed: &[u8; 32],
    ) -> Option<(PedersenCommitment, Self)> {
        let mut secrets = ProverSecrets::new(gamma_blinding);
        if !bit_width.is_power_of_two() || !(8..=MAX_BP_BITS).contains(&bit_width) {
            return None;
        }
        let val = amount.bits();
        if bit_width < 64 && (val >> bit_width) != 0 {
            return None;
        }

        let gens = bp_generators();
        let b_blind_table = EdwardsPoint::pedersen_h_table();

        let v_commit = PedersenCommitment(EdwardsPoint::commit_pedersen_ct(val, &secrets.gamma));
        let v_bytes = v_commit.to_bytes();

        let one = Scalar::from_u64(1);
        let neg_one = -one;

        secrets.alpha = Scalar::hash_from_parts("XCR.BP.ALPHA.V1", &[entropy_seed, &v_bytes]);
        secrets.rho = Scalar::hash_from_parts("XCR.BP.RHO.V1", &[entropy_seed, &v_bytes]);

        let mut a_pt = EdwardsPoint::mul_pedersen_h_ct(&secrets.alpha);
        let mut s_pt = b_blind_table.mul_ct(&secrets.rho);

        for i in 0..bit_width {
            let bit_u64 = (val >> i) & 1;
            // Branchless constant-time selection for `a_L[i] in {0, 1}`, `a_R[i] in {-1, 0}`,
            // and `-H_i` (`bit == 0`) vs `+G_i` (`bit == 1`):
            secrets.a_l[i] = ct_select_scalar(&Scalar::ZERO, &one, bit_u64);
            secrets.a_r[i] = ct_select_scalar(&neg_one, &Scalar::ZERO, bit_u64);
            let term = EdwardsPoint::ct_select(&gens.neg_h_vec[i], &gens.g_vec[i], bit_u64);
            a_pt = a_pt + term;

            let idx_bytes = (i as u32).to_le_bytes();
            let mut sl_i =
                Scalar::hash_from_parts("XCR.BP.SL.V1", &[entropy_seed, &v_bytes, &idx_bytes]);
            let mut sr_i =
                Scalar::hash_from_parts("XCR.BP.SR.V1", &[entropy_seed, &v_bytes, &idx_bytes]);
            s_pt = s_pt + gens.g_tables[i].mul_ct(&sl_i) + gens.h_tables[i].mul_ct(&sr_i);
            secrets.s_l[i] = sl_i;
            secrets.s_r[i] = sr_i;
            zeroize_scalar(&mut sl_i);
            zeroize_scalar(&mut sr_i);
        }

        let as_bytes = EdwardsPoint::batch_to_bytes(&[a_pt, s_pt]);
        let a_commit = as_bytes[0];
        let s_commit = as_bytes[1];

        let width_byte = [bit_width as u8];
        let mut y = Scalar::hash_from_parts(
            "XCR.BP.CHAL_Y.V1",
            &[&width_byte, &v_bytes, &a_commit, &s_commit],
        );
        if y == Scalar::ZERO {
            y = one;
        }
        let mut z = Scalar::hash_from_parts(
            "XCR.BP.CHAL_Z.V1",
            &[&width_byte, &v_bytes, &a_commit, &s_commit, y.as_bytes()],
        );
        if z == Scalar::ZERO {
            z = Scalar::from_u64(2);
        }
        let z_sq = z.square();

        let mut y_pows = [Scalar::ZERO; MAX_BP_BITS];
        fill_powers(&mut y_pows[..bit_width], y);

        for i in 0..bit_width {
            secrets.l0[i] = secrets.a_l[i] - z;
            secrets.r0[i] = (y_pows[i] * (secrets.a_r[i] + z)) + (z_sq * TWO_POWS_64[i]);
            secrets.r1[i] = y_pows[i] * secrets.s_r[i];
        }

        let mut t1 = inner_product(&secrets.l0[..bit_width], &secrets.r1[..bit_width])
            + inner_product(&secrets.s_l[..bit_width], &secrets.r0[..bit_width]);
        let mut t2 = inner_product(&secrets.s_l[..bit_width], &secrets.r1[..bit_width]);

        secrets.tau1 = Scalar::hash_from_parts("XCR.BP.TAU1.V1", &[entropy_seed, &a_commit]);
        secrets.tau2 = Scalar::hash_from_parts("XCR.BP.TAU2.V1", &[entropy_seed, &s_commit]);

        let t1_pt = EdwardsPoint::mul_double_ct(&t1, &secrets.tau1);
        let t2_pt = EdwardsPoint::mul_double_ct(&t2, &secrets.tau2);
        zeroize_scalar(&mut t1);
        zeroize_scalar(&mut t2);
        let t_commits = EdwardsPoint::batch_to_bytes(&[t1_pt, t2_pt]);
        let t1_commit = t_commits[0];
        let t2_commit = t_commits[1];

        let mut x = Scalar::hash_from_parts(
            "XCR.BP.CHAL_X.V1",
            &[y.as_bytes(), z.as_bytes(), &t1_commit, &t2_commit],
        );
        if x == Scalar::ZERO {
            x = one;
        }
        let x_sq = x.square();

        for i in 0..bit_width {
            secrets.l_eval[i] = secrets.l0[i] + (x * secrets.s_l[i]);
            secrets.r_eval[i] = secrets.r0[i] + (x * secrets.r1[i]);
        }

        let t_hat = inner_product(&secrets.l_eval[..bit_width], &secrets.r_eval[..bit_width]);
        secrets.tau_x = (secrets.tau2 * x_sq) + (secrets.tau1 * x) + (z_sq * secrets.gamma);
        secrets.mu = secrets.alpha + (secrets.rho * x);
        let tau_x_out = secrets.tau_x;
        let mu_out = secrets.mu;

        let mut w_chal = Scalar::hash_from_parts(
            "XCR.BP.CHAL_W.V1",
            &[
                x.as_bytes(),
                tau_x_out.as_bytes(),
                mu_out.as_bytes(),
                t_hat.as_bytes(),
            ],
        );
        if w_chal == Scalar::ZERO {
            w_chal = one;
        }

        let y_inv = y.invert().expect("non-zero y");
        let ipa = prove_ipa_deferred(
            gens,
            bit_width,
            w_chal,
            y_inv,
            &secrets.l_eval[..bit_width],
            &secrets.r_eval[..bit_width],
        );
        drop(secrets);

        Some((
            v_commit,
            Self {
                a_commit,
                s_commit,
                t1_commit,
                t2_commit,
                tau_x: tau_x_out,
                mu: mu_out,
                t_hat,
                ipa,
            },
        ))
    }

    /// Single-MSM Bulletproof verifier (`Bünz et al. Section 3.1/4.2`) using cached generator tables,
    /// stack buffers, single Montgomery batch inversion, and zero-inversion complement weights (`s_i^-1 == s_{(n-1)^i}`).
    pub fn verify(&self, v_commit: &PedersenCommitment, bit_width: usize) -> bool {
        if !bit_width.is_power_of_two() || !(8..=MAX_BP_BITS).contains(&bit_width) {
            return false;
        }
        let rounds = bit_width.trailing_zeros() as usize;
        if self.ipa.l_vec.len() != rounds || self.ipa.r_vec.len() != rounds {
            return false;
        }
        let Some(a_pt) = EdwardsPoint::from_bytes_torsion_free(&self.a_commit) else {
            return false;
        };
        let Some(s_pt) = EdwardsPoint::from_bytes_torsion_free(&self.s_commit) else {
            return false;
        };
        let Some(t1_pt) = EdwardsPoint::from_bytes_torsion_free(&self.t1_commit) else {
            return false;
        };
        let Some(t2_pt) = EdwardsPoint::from_bytes_torsion_free(&self.t2_commit) else {
            return false;
        };
        if !v_commit.0.is_torsion_free() {
            return false;
        }

        let gens = bp_generators();
        let b_val_table = EdwardsPoint::basepoint_table();
        let b_blind_table = EdwardsPoint::pedersen_h_table();
        let v_bytes = v_commit.to_bytes();
        let one = Scalar::from_u64(1);

        let width_byte = [bit_width as u8];
        let mut y = Scalar::hash_from_parts(
            "XCR.BP.CHAL_Y.V1",
            &[&width_byte, &v_bytes, &self.a_commit, &self.s_commit],
        );
        if y == Scalar::ZERO {
            y = one;
        }
        let mut z = Scalar::hash_from_parts(
            "XCR.BP.CHAL_Z.V1",
            &[
                &width_byte,
                &v_bytes,
                &self.a_commit,
                &self.s_commit,
                y.as_bytes(),
            ],
        );
        if z == Scalar::ZERO {
            z = Scalar::from_u64(2);
        }
        let z_sq = z.square();
        let z_cubed = z_sq * z;

        let mut y_pows = [Scalar::ZERO; MAX_BP_BITS];
        fill_powers(&mut y_pows[..bit_width], y);

        let sum_y = y_pows[..bit_width]
            .iter()
            .copied()
            .fold(Scalar::ZERO, |acc, v| acc + v);
        let sum_two = sum_two_pows(bit_width);
        let delta_yz = ((z - z_sq) * sum_y) - (z_cubed * sum_two);

        let mut x = Scalar::hash_from_parts(
            "XCR.BP.CHAL_X.V1",
            &[y.as_bytes(), z.as_bytes(), &self.t1_commit, &self.t2_commit],
        );
        if x == Scalar::ZERO {
            x = one;
        }
        let x_sq = x.square();

        // 1. Verify polynomial commitment check via shared-doubling Straus MSM:
        let poly_check = EdwardsPoint::vartime_multiscalar_mul_with_tables(
            &[
                (self.t_hat - delta_yz, b_val_table),
                (self.tau_x, b_blind_table),
            ],
            &[(-z_sq, v_commit.0), (-x, t1_pt), (-x_sq, t2_pt)],
        );
        if poly_check != EdwardsPoint::identity() {
            return false;
        }

        // 2. Single-pass combined Inner-Product check over cached `G_i, H_i, U_ipa, B_blind` tables:
        let mut w_chal = Scalar::hash_from_parts(
            "XCR.BP.CHAL_W.V1",
            &[
                x.as_bytes(),
                self.tau_x.as_bytes(),
                self.mu.as_bytes(),
                self.t_hat.as_bytes(),
            ],
        );
        if w_chal == Scalar::ZERO {
            w_chal = one;
        }

        let mut transcript_seed = w_chal.0;
        let mut challenges = [Scalar::ZERO; MAX_BP_ROUNDS];
        let mut to_invert = [Scalar::ZERO; 1 + MAX_BP_ROUNDS];
        to_invert[0] = y;
        let mut l_pts = [EdwardsPoint::identity(); MAX_BP_ROUNDS];
        let mut r_pts = [EdwardsPoint::identity(); MAX_BP_ROUNDS];

        for round in 0..rounds {
            let Some(l_pt) = EdwardsPoint::from_bytes_torsion_free(&self.ipa.l_vec[round]) else {
                return false;
            };
            let Some(r_pt) = EdwardsPoint::from_bytes_torsion_free(&self.ipa.r_vec[round]) else {
                return false;
            };
            let mut u_chal = Scalar::hash_from_parts(
                "XCR.BP.IPA_ROUND.V1",
                &[
                    &transcript_seed,
                    &self.ipa.l_vec[round],
                    &self.ipa.r_vec[round],
                ],
            );
            if u_chal == Scalar::ZERO {
                u_chal = one;
            }
            transcript_seed = u_chal.0;
            l_pts[round] = l_pt;
            r_pts[round] = r_pt;
            challenges[round] = u_chal;
            to_invert[1 + round] = u_chal;
        }

        if Scalar::batch_invert(&mut to_invert[..1 + rounds]).is_none() {
            return false;
        }
        let y_inv = to_invert[0];
        let inv_challenges = &to_invert[1..1 + rounds];

        let mut y_inv_pows = [Scalar::ZERO; MAX_BP_BITS];
        fill_powers(&mut y_inv_pows[..bit_width], y_inv);

        let mut dyn_terms = [(Scalar::ZERO, EdwardsPoint::identity()); 1 + 2 * MAX_BP_ROUNDS];
        dyn_terms[0] = (x, s_pt);
        for round in 0..rounds {
            dyn_terms[1 + 2 * round] = (challenges[round].square(), l_pts[round]);
            dyn_terms[2 + 2 * round] = (inv_challenges[round].square(), r_pts[round]);
        }

        let mut s_weights = [Scalar::ZERO; MAX_BP_BITS];
        fill_s_weights(
            &mut s_weights[..bit_width],
            rounds,
            &challenges[..rounds],
            inv_challenges,
        );

        let mut fixed_terms: [(Scalar, &PrecomputedPointTable); 2 + 2 * MAX_BP_BITS] =
            [(Scalar::ZERO, b_blind_table); 2 + 2 * MAX_BP_BITS];
        fixed_terms[0] = (-self.mu, b_blind_table);
        fixed_terms[1] = (
            (self.t_hat - (self.ipa.a * self.ipa.b)) * w_chal,
            &gens.u_table,
        );

        for i in 0..bit_width {
            let s_inv = s_weights[(bit_width - 1) ^ i];
            let g_coeff = -((self.ipa.a * s_weights[i]) + z);
            let h_coeff = z - (((self.ipa.b * s_inv) - (z_sq * TWO_POWS_64[i])) * y_inv_pows[i]);
            fixed_terms[2 + 2 * i] = (g_coeff, &gens.g_tables[i]);
            fixed_terms[3 + 2 * i] = (h_coeff, &gens.h_tables[i]);
        }

        let combined = EdwardsPoint::vartime_multiscalar_mul_with_tables(
            &fixed_terms[..2 + 2 * bit_width],
            &dyn_terms[..1 + 2 * rounds],
        );
        (a_pt + combined) == EdwardsPoint::identity()
    }

    /// Randomized Multi-Proof Batch Verifier (`Bünz et al. Section 4.3`):
    /// Collapses `M` independent Bulletproofs into a **single** 131-generator fixed MSM + shared 256-doubling pass
    /// and a **single** Montgomery `Scalar::batch_invert` across all `M * (1 + log2(n))` challenges!
    pub fn verify_batch(
        items: &[(&PedersenCommitment, &Self)],
        bit_width: usize,
        batch_entropy: &[u8; 32],
    ) -> bool {
        if items.is_empty() {
            return true;
        }
        if items.len() == 1 {
            return items[0].1.verify(items[0].0, bit_width);
        }
        if !bit_width.is_power_of_two() || !(8..=MAX_BP_BITS).contains(&bit_width) {
            return false;
        }
        let rounds = bit_width.trailing_zeros() as usize;
        let gens = bp_generators();
        let b_val_table = EdwardsPoint::basepoint_table();
        let b_blind_table = EdwardsPoint::pedersen_h_table();
        let one = Scalar::from_u64(1);
        let sum_two = sum_two_pows(bit_width);
        let width_byte = [bit_width as u8];

        struct ParsedBatchItem {
            z: Scalar,
            z_sq: Scalar,
            beta_k: Scalar,
            challenges: [Scalar; MAX_BP_ROUNDS],
            l_pts: [EdwardsPoint; MAX_BP_ROUNDS],
            r_pts: [EdwardsPoint; MAX_BP_ROUNDS],
        }

        let inv_stride = 1 + rounds;
        let mut parsed = Vec::with_capacity(items.len());
        let mut to_invert = Vec::with_capacity(items.len() * inv_stride);
        let mut dyn_terms: Vec<(Scalar, EdwardsPoint)> =
            Vec::with_capacity(items.len() * (5 + 2 * rounds));

        // Pre-hash every proof's full transcript (`V_k`, `A_k`, `S_k`, `T1_k`, `T2_k`, `tau_x`,
        // `mu`, `t_hat`, `L_0..L_{rounds-1}`, `R_0..R_{rounds-1}`, `a`, `b`) and fold a batch-wide
        // digest so per-proof weights `z_k` (`alpha_k`, `beta_k`) bind every proof element.
        let mut v_bytes_list = Vec::with_capacity(items.len());
        let mut proof_digests = Vec::with_capacity(items.len());
        let mut batch_digest = domain_hash(
            "XCR.BP.BATCH_INIT.V2",
            &[
                batch_entropy,
                &width_byte,
                &(items.len() as u32).to_le_bytes(),
            ],
        )
        .0;
        for (idx, &(v_commit, proof)) in items.iter().enumerate() {
            if proof.ipa.l_vec.len() != rounds || proof.ipa.r_vec.len() != rounds {
                return false;
            }
            let v_bytes = v_commit.to_bytes();
            let item_digest = full_proof_transcript_digest(bit_width, &v_bytes, proof);
            let idx_bytes = (idx as u32).to_le_bytes();
            batch_digest = domain_hash(
                "XCR.BP.BATCH_ACC.V2",
                &[&batch_digest, &idx_bytes, &item_digest],
            )
            .0;
            v_bytes_list.push(v_bytes);
            proof_digests.push(item_digest);
        }

        let mut b_val_scalar = Scalar::ZERO;
        let mut b_blind_scalar = Scalar::ZERO;
        let mut u_scalar = Scalar::ZERO;

        for (idx, &(v_commit, proof)) in items.iter().enumerate() {
            let Some(a_pt) = EdwardsPoint::from_bytes_torsion_free(&proof.a_commit) else {
                return false;
            };
            let Some(s_pt) = EdwardsPoint::from_bytes_torsion_free(&proof.s_commit) else {
                return false;
            };
            let Some(t1_pt) = EdwardsPoint::from_bytes_torsion_free(&proof.t1_commit) else {
                return false;
            };
            let Some(t2_pt) = EdwardsPoint::from_bytes_torsion_free(&proof.t2_commit) else {
                return false;
            };
            if !v_commit.0.is_torsion_free() {
                return false;
            }

            let v_bytes = v_bytes_list[idx];
            let full_transcript = &proof_digests[idx];
            let mut y = Scalar::hash_from_parts(
                "XCR.BP.CHAL_Y.V1",
                &[&width_byte, &v_bytes, &proof.a_commit, &proof.s_commit],
            );
            if y == Scalar::ZERO {
                y = one;
            }
            let mut z = Scalar::hash_from_parts(
                "XCR.BP.CHAL_Z.V1",
                &[
                    &width_byte,
                    &v_bytes,
                    &proof.a_commit,
                    &proof.s_commit,
                    y.as_bytes(),
                ],
            );
            if z == Scalar::ZERO {
                z = Scalar::from_u64(2);
            }
            let z_sq = z.square();
            let z_cubed = z_sq * z;

            let mut y_pows = [Scalar::ZERO; MAX_BP_BITS];
            fill_powers(&mut y_pows[..bit_width], y);
            let sum_y = y_pows[..bit_width]
                .iter()
                .copied()
                .fold(Scalar::ZERO, |acc, v| acc + v);
            let delta_yz = ((z - z_sq) * sum_y) - (z_cubed * sum_two);

            let mut x = Scalar::hash_from_parts(
                "XCR.BP.CHAL_X.V1",
                &[
                    y.as_bytes(),
                    z.as_bytes(),
                    &proof.t1_commit,
                    &proof.t2_commit,
                ],
            );
            if x == Scalar::ZERO {
                x = one;
            }
            let x_sq = x.square();

            let mut w_chal = Scalar::hash_from_parts(
                "XCR.BP.CHAL_W.V1",
                &[
                    x.as_bytes(),
                    proof.tau_x.as_bytes(),
                    proof.mu.as_bytes(),
                    proof.t_hat.as_bytes(),
                ],
            );
            if w_chal == Scalar::ZERO {
                w_chal = one;
            }

            let idx_bytes = (idx as u32).to_le_bytes();
            let mut z_k_alpha = Scalar::hash_from_parts(
                "XCR.BP.BATCH_ALPHA.V2",
                &[batch_entropy, &batch_digest, &idx_bytes, full_transcript],
            );
            if z_k_alpha == Scalar::ZERO {
                z_k_alpha = one;
            }
            let mut z_k = Scalar::hash_from_parts(
                "XCR.BP.BATCH_BETA.V2",
                &[batch_entropy, &batch_digest, &idx_bytes, full_transcript],
            );
            if z_k == Scalar::ZERO {
                z_k = one;
            }
            let alpha_k = z_k_alpha;
            let beta_k = z_k;

            // 1. Fold polynomial check weighted by `alpha_k`:
            b_val_scalar = b_val_scalar + (alpha_k * (proof.t_hat - delta_yz));
            b_blind_scalar = b_blind_scalar + (alpha_k * proof.tau_x) - (beta_k * proof.mu);
            u_scalar = u_scalar + (beta_k * ((proof.t_hat - (proof.ipa.a * proof.ipa.b)) * w_chal));

            dyn_terms.push((-(alpha_k * z_sq), v_commit.0));
            dyn_terms.push((-(alpha_k * x), t1_pt));
            dyn_terms.push((-(alpha_k * x_sq), t2_pt));
            dyn_terms.push((beta_k, a_pt));
            dyn_terms.push((beta_k * x, s_pt));

            to_invert.push(y);
            let mut transcript_seed = w_chal.0;
            let mut challenges = [Scalar::ZERO; MAX_BP_ROUNDS];
            let mut l_pts = [EdwardsPoint::identity(); MAX_BP_ROUNDS];
            let mut r_pts = [EdwardsPoint::identity(); MAX_BP_ROUNDS];

            for round in 0..rounds {
                let Some(l_pt) = EdwardsPoint::from_bytes_torsion_free(&proof.ipa.l_vec[round])
                else {
                    return false;
                };
                let Some(r_pt) = EdwardsPoint::from_bytes_torsion_free(&proof.ipa.r_vec[round])
                else {
                    return false;
                };
                let mut u_chal = Scalar::hash_from_parts(
                    "XCR.BP.IPA_ROUND.V1",
                    &[
                        &transcript_seed,
                        &proof.ipa.l_vec[round],
                        &proof.ipa.r_vec[round],
                    ],
                );
                if u_chal == Scalar::ZERO {
                    u_chal = one;
                }
                transcript_seed = u_chal.0;
                challenges[round] = u_chal;
                l_pts[round] = l_pt;
                r_pts[round] = r_pt;
                to_invert.push(u_chal);
            }

            parsed.push(ParsedBatchItem {
                z,
                z_sq,
                beta_k,
                challenges,
                l_pts,
                r_pts,
            });
        }

        if Scalar::batch_invert(&mut to_invert).is_none() {
            return false;
        }

        let mut g_scalars = [Scalar::ZERO; MAX_BP_BITS];
        let mut h_scalars = [Scalar::ZERO; MAX_BP_BITS];

        for (idx, ((_, proof), item)) in items.iter().zip(parsed.iter()).enumerate() {
            let inv_slice = &to_invert[idx * inv_stride..(idx + 1) * inv_stride];
            let y_inv = inv_slice[0];
            let inv_challenges = &inv_slice[1..];

            let mut y_inv_pows = [Scalar::ZERO; MAX_BP_BITS];
            fill_powers(&mut y_inv_pows[..bit_width], y_inv);

            for round in 0..rounds {
                dyn_terms.push((
                    item.beta_k * item.challenges[round].square(),
                    item.l_pts[round],
                ));
                dyn_terms.push((
                    item.beta_k * inv_challenges[round].square(),
                    item.r_pts[round],
                ));
            }

            let mut s_weights = [Scalar::ZERO; MAX_BP_BITS];
            fill_s_weights(
                &mut s_weights[..bit_width],
                rounds,
                &item.challenges[..rounds],
                inv_challenges,
            );

            for i in 0..bit_width {
                let s_inv = s_weights[(bit_width - 1) ^ i];
                let g_coeff = -((proof.ipa.a * s_weights[i]) + item.z);
                let h_coeff = item.z
                    - (((proof.ipa.b * s_inv) - (item.z_sq * TWO_POWS_64[i])) * y_inv_pows[i]);
                g_scalars[i] = g_scalars[i] + (item.beta_k * g_coeff);
                h_scalars[i] = h_scalars[i] + (item.beta_k * h_coeff);
            }
        }

        let mut fixed_terms: [(Scalar, &PrecomputedPointTable); 3 + 2 * MAX_BP_BITS] =
            [(Scalar::ZERO, b_blind_table); 3 + 2 * MAX_BP_BITS];
        fixed_terms[0] = (b_val_scalar, b_val_table);
        fixed_terms[1] = (b_blind_scalar, b_blind_table);
        fixed_terms[2] = (u_scalar, &gens.u_table);
        for i in 0..bit_width {
            fixed_terms[3 + 2 * i] = (g_scalars[i], &gens.g_tables[i]);
            fixed_terms[4 + 2 * i] = (h_scalars[i], &gens.h_tables[i]);
        }

        EdwardsPoint::vartime_multiscalar_mul_with_tables(
            &fixed_terms[..3 + 2 * bit_width],
            &dyn_terms,
        ) == EdwardsPoint::identity()
    }

    /// Serializes into compact fixed-stride wire bytes (`672 bytes` for `bit_width = 64`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let rounds = self.ipa.l_vec.len();
        let mut out = Vec::with_capacity((9 + 2 * rounds) * 32);
        out.extend_from_slice(&self.a_commit);
        out.extend_from_slice(&self.s_commit);
        out.extend_from_slice(&self.t1_commit);
        out.extend_from_slice(&self.t2_commit);
        out.extend_from_slice(self.tau_x.as_bytes());
        out.extend_from_slice(self.mu.as_bytes());
        out.extend_from_slice(self.t_hat.as_bytes());
        for l in &self.ipa.l_vec {
            out.extend_from_slice(l);
        }
        for r in &self.ipa.r_vec {
            out.extend_from_slice(r);
        }
        out.extend_from_slice(self.ipa.a.as_bytes());
        out.extend_from_slice(self.ipa.b.as_bytes());
        out
    }

    /// Deserializes a compact Bulletproof for `bit_width` (`rounds = log2(bit_width)`).
    pub fn from_bytes(bytes: &[u8], bit_width: usize) -> Option<Self> {
        if !bit_width.is_power_of_two() || !(8..=MAX_BP_BITS).contains(&bit_width) {
            return None;
        }
        let rounds = bit_width.trailing_zeros() as usize;
        let expected_len = (9 + 2 * rounds) * 32;
        if bytes.len() != expected_len {
            return None;
        }
        let mut pos = 0usize;
        let mut next32 = || -> [u8; 32] {
            let arr: [u8; 32] = bytes[pos..pos + 32].try_into().unwrap();
            pos += 32;
            arr
        };

        let a_commit = next32();
        let s_commit = next32();
        let t1_commit = next32();
        let t2_commit = next32();
        let tau_x = Scalar::from_canonical_bytes(&next32())?;
        let mu = Scalar::from_canonical_bytes(&next32())?;
        let t_hat = Scalar::from_canonical_bytes(&next32())?;

        let mut l_vec = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            l_vec.push(next32());
        }
        let mut r_vec = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            r_vec.push(next32());
        }
        let a = Scalar::from_canonical_bytes(&next32())?;
        let b = Scalar::from_canonical_bytes(&next32())?;

        Some(Self {
            a_commit,
            s_commit,
            t1_commit,
            t2_commit,
            tau_x,
            mu,
            t_hat,
            ipa: InnerProductProof { l_vec, r_vec, a, b },
        })
    }
}

#[inline]
fn full_proof_transcript_digest(
    bit_width: usize,
    v_bytes: &[u8; 32],
    proof: &BulletproofRange64,
) -> [u8; 32] {
    let mut buf = [0u8; 1 + (10 + 2 * MAX_BP_ROUNDS) * 32];
    buf[0] = bit_width as u8;
    let mut pos = 1usize;
    let mut push32 = |chunk: &[u8; 32]| {
        buf[pos..pos + 32].copy_from_slice(chunk);
        pos += 32;
    };
    push32(v_bytes);
    push32(&proof.a_commit);
    push32(&proof.s_commit);
    push32(&proof.t1_commit);
    push32(&proof.t2_commit);
    push32(proof.tau_x.as_bytes());
    push32(proof.mu.as_bytes());
    push32(proof.t_hat.as_bytes());
    for l in &proof.ipa.l_vec {
        push32(l);
    }
    for r in &proof.ipa.r_vec {
        push32(r);
    }
    push32(proof.ipa.a.as_bytes());
    push32(proof.ipa.b.as_bytes());
    domain_hash("XCR.BP.PROOF_TRANSCRIPT.V2", &[&buf[..pos]]).0
}

#[inline]
fn inner_product(a: &[Scalar], b: &[Scalar]) -> Scalar {
    let mut sum = Scalar::ZERO;
    for (&x, &y) in a.iter().zip(b.iter()) {
        sum = sum + (x * y);
    }
    sum
}

#[inline]
fn fill_powers(dst: &mut [Scalar], base: Scalar) {
    let mut cur = Scalar::from_u64(1);
    for slot in dst {
        *slot = cur;
        cur = cur * base;
    }
}

#[inline]
fn sum_two_pows(bit_width: usize) -> Scalar {
    if bit_width == 64 {
        Scalar::from_u64(u64::MAX)
    } else {
        Scalar::from_u64((1u64 << bit_width) - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact copy of the pre-optimization `BulletproofRange64::prove` (with explicit `h_prime` EC muls
    /// and recursive `InnerProductProof::prove` point foldings) to assert 100% bit-identical 672B wire output!
    fn legacy_prove_reference(
        amount: Amount,
        gamma_blinding: Scalar,
        bit_width: usize,
        entropy_seed: &[u8; 32],
    ) -> (PedersenCommitment, Vec<u8>) {
        let val = amount.bits();
        let gens = bp_generators();
        let b_val_table = EdwardsPoint::basepoint_table();
        let b_blind_table = EdwardsPoint::pedersen_h_table();
        let v_pt =
            b_val_table.mul_ct(&Scalar::from_u64(val)) + b_blind_table.mul_ct(&gamma_blinding);
        let v_commit = PedersenCommitment(v_pt);
        let v_bytes = v_commit.to_bytes();

        let mut a_l = Vec::with_capacity(bit_width);
        let mut a_r = Vec::with_capacity(bit_width);
        let mut s_l = Vec::with_capacity(bit_width);
        let mut s_r = Vec::with_capacity(bit_width);
        let one = Scalar::from_u64(1);

        let alpha = Scalar::hash_from_parts("XCR.BP.ALPHA.V1", &[entropy_seed, &v_bytes]);
        let rho = Scalar::hash_from_parts("XCR.BP.RHO.V1", &[entropy_seed, &v_bytes]);

        let mut a_pt = b_blind_table.mul_ct(&alpha);
        let mut s_fixed_terms: Vec<(Scalar, &PrecomputedPointTable)> =
            Vec::with_capacity(1 + 2 * bit_width);
        s_fixed_terms.push((rho, b_blind_table));

        for i in 0..bit_width {
            let bit_u64 = (val >> i) & 1;
            let bit = Scalar::from_u64(bit_u64);
            a_l.push(bit);
            a_r.push(bit - one);
            let term = EdwardsPoint::ct_select(&gens.neg_h_vec[i], &gens.g_vec[i], bit_u64);
            a_pt = a_pt + term;

            let sl_i = Scalar::hash_from_parts(
                "XCR.BP.SL.V1",
                &[entropy_seed, &v_bytes, &(i as u32).to_le_bytes()],
            );
            let sr_i = Scalar::hash_from_parts(
                "XCR.BP.SR.V1",
                &[entropy_seed, &v_bytes, &(i as u32).to_le_bytes()],
            );
            s_fixed_terms.push((sl_i, &gens.g_tables[i]));
            s_fixed_terms.push((sr_i, &gens.h_tables[i]));
            s_l.push(sl_i);
            s_r.push(sr_i);
        }

        let s_pt = EdwardsPoint::vartime_multiscalar_mul_with_tables(&s_fixed_terms, &[]);
        let a_commit = a_pt.to_bytes();
        let s_commit = s_pt.to_bytes();

        let width_byte = [bit_width as u8];
        let mut y = Scalar::hash_from_parts(
            "XCR.BP.CHAL_Y.V1",
            &[&width_byte, &v_bytes, &a_commit, &s_commit],
        );
        if y == Scalar::ZERO {
            y = one;
        }
        let mut z = Scalar::hash_from_parts(
            "XCR.BP.CHAL_Z.V1",
            &[&width_byte, &v_bytes, &a_commit, &s_commit, y.as_bytes()],
        );
        if z == Scalar::ZERO {
            z = Scalar::from_u64(2);
        }
        let z_sq = z * z;

        let mut y_pows = vec![Scalar::ZERO; bit_width];
        fill_powers(&mut y_pows, y);

        let mut l0 = Vec::with_capacity(bit_width);
        let mut r0 = Vec::with_capacity(bit_width);
        let mut r1 = Vec::with_capacity(bit_width);
        for i in 0..bit_width {
            l0.push(a_l[i] - z);
            r0.push((y_pows[i] * (a_r[i] + z)) + (z_sq * TWO_POWS_64[i]));
            r1.push(y_pows[i] * s_r[i]);
        }
        let l1 = s_l;
        let t1 = inner_product(&l0, &r1) + inner_product(&l1, &r0);
        let t2 = inner_product(&l1, &r1);

        let tau1 = Scalar::hash_from_parts("XCR.BP.TAU1.V1", &[entropy_seed, &a_commit]);
        let tau2 = Scalar::hash_from_parts("XCR.BP.TAU2.V1", &[entropy_seed, &s_commit]);

        let t1_commit = (b_val_table.mul_ct(&t1) + b_blind_table.mul_ct(&tau1)).to_bytes();
        let t2_commit = (b_val_table.mul_ct(&t2) + b_blind_table.mul_ct(&tau2)).to_bytes();

        let mut x = Scalar::hash_from_parts(
            "XCR.BP.CHAL_X.V1",
            &[y.as_bytes(), z.as_bytes(), &t1_commit, &t2_commit],
        );
        if x == Scalar::ZERO {
            x = one;
        }
        let x_sq = x * x;

        let mut l_eval = Vec::with_capacity(bit_width);
        let mut r_eval = Vec::with_capacity(bit_width);
        for i in 0..bit_width {
            l_eval.push(l0[i] + (x * l1[i]));
            r_eval.push(r0[i] + (x * r1[i]));
        }

        let t_hat = inner_product(&l_eval, &r_eval);
        let tau_x = (tau2 * x_sq) + (tau1 * x) + (z_sq * gamma_blinding);
        let mu = alpha + (rho * x);

        let mut w_chal = Scalar::hash_from_parts(
            "XCR.BP.CHAL_W.V1",
            &[
                x.as_bytes(),
                tau_x.as_bytes(),
                mu.as_bytes(),
                t_hat.as_bytes(),
            ],
        );
        if w_chal == Scalar::ZERO {
            w_chal = one;
        }
        let u_scaled = gens.u_table.mul_ct(&w_chal);

        let y_inv = y.invert().unwrap();
        let mut y_inv_pows = vec![Scalar::ZERO; bit_width];
        fill_powers(&mut y_inv_pows, y_inv);
        let mut h_prime = Vec::with_capacity(bit_width);
        for i in 0..bit_width {
            h_prime.push(gens.h_tables[i].mul_ct(&y_inv_pows[i]));
        }

        let ipa = InnerProductProof::prove(
            gens.g_vec[..bit_width].to_vec(),
            h_prime,
            &u_scaled,
            l_eval,
            r_eval,
            w_chal.0,
        );
        let bp = BulletproofRange64 {
            a_commit,
            s_commit,
            t1_commit,
            t2_commit,
            tau_x,
            mu,
            t_hat,
            ipa,
        };
        (v_commit, bp.to_bytes())
    }

    #[test]
    fn logarithmic_64bit_bulletproof_is_672_bytes_and_verifies_soundly() {
        let amount = Amount::from_bits(123_456_789_012_345);
        let blind = Scalar::hash_from_parts("TEST.BP", &[b"gamma-64"]);

        let (commit, proof) =
            BulletproofRange64::prove(amount, blind, 64, &[0x5a; 32]).expect("64-bit bulletproof");
        let wire = proof.to_bytes();
        assert_eq!(wire.len(), BulletproofRange64::SERIALIZED_SIZE_64BIT); // 672 bytes!

        // CRITICAL: Verify 100% bit-for-bit identical 672-byte wire output against reference prover!
        let (ref_commit, ref_wire) = legacy_prove_reference(amount, blind, 64, &[0x5a; 32]);
        assert_eq!(commit.to_bytes(), ref_commit.to_bytes());
        assert_eq!(wire, ref_wire);

        // Also check edge cases (0 and u64::MAX on 64-bit, plus 8-bit width):
        for (val, width) in [(0u64, 64usize), (u64::MAX, 64usize), (255u64, 8usize)] {
            let (c_fast, p_fast) =
                BulletproofRange64::prove(Amount::from_bits(val), blind, width, &[0x3c; 32])
                    .unwrap();
            let (c_ref, w_ref) =
                legacy_prove_reference(Amount::from_bits(val), blind, width, &[0x3c; 32]);
            assert_eq!(c_fast.to_bytes(), c_ref.to_bytes());
            assert_eq!(p_fast.to_bytes(), w_ref);
            assert!(p_fast.verify(&c_fast, width));
        }

        let decoded = BulletproofRange64::from_bytes(&wire, 64).expect("decode 672B proof");
        assert!(decoded.verify(&commit, 64));

        // Standalone InnerProductProof::verify roundtrip test:
        let gens = bp_generators();
        let u_pt = gens.u_table.0[1];
        let a_vec = vec![
            Scalar::from_u64(3),
            Scalar::from_u64(5),
            Scalar::from_u64(7),
            Scalar::from_u64(11),
        ];
        let b_vec = vec![
            Scalar::from_u64(2),
            Scalar::from_u64(4),
            Scalar::from_u64(6),
            Scalar::from_u64(8),
        ];
        let ab = inner_product(&a_vec, &b_vec);
        let mut p_pt = ab * &u_pt;
        for i in 0..4 {
            p_pt = p_pt + (a_vec[i] * &gens.g_vec[i]) + (b_vec[i] * &(-gens.neg_h_vec[i]));
        }
        let h_slice: Vec<EdwardsPoint> = (0..4).map(|i| -gens.neg_h_vec[i]).collect();
        let ipa_pf = InnerProductProof::prove(
            gens.g_vec[..4].to_vec(),
            h_slice.clone(),
            &u_pt,
            a_vec,
            b_vec,
            [0x19; 32],
        );
        assert!(ipa_pf.verify(&gens.g_vec[..4], &h_slice, &u_pt, &p_pt, [0x19; 32]));

        // Wrong commitment (`+1 bit`) must be rejected by both polynomial and IPA checks:
        let tampered_commit =
            PedersenCommitment::commit(Amount::from_bits(amount.bits() + 1), blind);
        assert!(!decoded.verify(&tampered_commit, 64));

        // Corrupted IPA scalar or point must be rejected:
        let mut bad_wire = wire.clone();
        bad_wire[400] ^= 0x01;
        if let Some(corrupted) = BulletproofRange64::from_bytes(&bad_wire, 64) {
            assert!(!corrupted.verify(&commit, 64));
        }

        // Value overflowing an 8-bit range (`256 >= 2^8`) cannot produce an 8-bit proof:
        assert!(BulletproofRange64::prove(Amount::from_bits(256), blind, 8, &[0x11; 32]).is_none());

        // Multi-proof batch verification accepts valid batches and rejects if any proof is forged:
        let (c2, p2) = BulletproofRange64::prove(
            Amount::from_bits(9_876_543),
            Scalar::from_u64(42),
            64,
            &[0x77; 32],
        )
        .unwrap();
        assert!(BulletproofRange64::verify_batch(
            &[(&commit, &decoded), (&c2, &p2)],
            64,
            &[0x99; 32],
        ));
        assert!(!BulletproofRange64::verify_batch(
            &[(&tampered_commit, &decoded), (&c2, &p2)],
            64,
            &[0x99; 32],
        ));
    }

    #[test]
    fn rejects_torsion_malleated_commitment_even_when_z_is_even() {
        // Canonical order-2 torsion point `(0, -1)` (`y = p - 1 = 2^255 - 20`):
        let mut order2_bytes = [0xffu8; 32];
        order2_bytes[0] = 0xec;
        order2_bytes[31] = 0x7f;
        let order2 = EdwardsPoint::from_bytes(&order2_bytes).expect("order-2 torsion point");
        assert_ne!(order2, EdwardsPoint::identity());
        assert_eq!(order2.double(), EdwardsPoint::identity());
        assert!(!order2.is_torsion_free());

        // Zero commitment (`0*B + 0*H == identity`) has zero torsion and still verifies cleanly:
        let (zero_c, zero_p) =
            BulletproofRange64::prove(Amount::ZERO, Scalar::ZERO, 64, &[0x21; 32]).unwrap();
        assert_eq!(zero_c.0, EdwardsPoint::identity());
        assert!(zero_p.verify(&zero_c, 64));

        // Construct a malicious range proof bound to `malleated = v_commit + order2` by grinding
        // `seed` until Fiat-Shamir `z` is even AND `-z^2` is even (annihilating `order2` in
        // `(-z^2) * malleated` inside `poly_check`!):
        let val = 500_000u64;
        let amount = Amount::from_bits(val);
        let gamma = Scalar::hash_from_parts("TEST.TORSION.GAMMA", &[b"g1"]);
        let base_commit = PedersenCommitment::commit(amount, gamma);
        let malleated_commit = PedersenCommitment(base_commit.0 + order2);
        let v_bytes = malleated_commit.to_bytes();
        let gens = bp_generators();
        let b_blind_table = EdwardsPoint::pedersen_h_table();
        let one = Scalar::from_u64(1);
        let neg_one = -one;
        let bit_width = 64usize;
        let width_byte = [bit_width as u8];

        let mut forged_opt = None;
        for attempt in 0u32..512 {
            let mut entropy_seed = [0u8; 32];
            entropy_seed[0..4].copy_from_slice(&attempt.to_le_bytes());
            let alpha = Scalar::hash_from_parts("XCR.BP.ALPHA.V1", &[&entropy_seed, &v_bytes]);
            let rho = Scalar::hash_from_parts("XCR.BP.RHO.V1", &[&entropy_seed, &v_bytes]);
            let mut a_pt = EdwardsPoint::mul_pedersen_h_ct(&alpha);
            let mut a_l = [Scalar::ZERO; MAX_BP_BITS];
            let mut a_r = [Scalar::ZERO; MAX_BP_BITS];
            let mut s_l = [Scalar::ZERO; MAX_BP_BITS];
            let mut s_r = [Scalar::ZERO; MAX_BP_BITS];
            let mut s_fixed_terms = [(Scalar::ZERO, b_blind_table); 1 + 2 * MAX_BP_BITS];
            s_fixed_terms[0] = (rho, b_blind_table);
            for i in 0..bit_width {
                let bit_u64 = (val >> i) & 1;
                let bit = Scalar::from_u64(bit_u64);
                a_l[i] = bit;
                a_r[i] = bit + neg_one;
                a_pt = a_pt + EdwardsPoint::ct_select(&gens.neg_h_vec[i], &gens.g_vec[i], bit_u64);
                let idx_bytes = (i as u32).to_le_bytes();
                let sl_i =
                    Scalar::hash_from_parts("XCR.BP.SL.V1", &[&entropy_seed, &v_bytes, &idx_bytes]);
                let sr_i =
                    Scalar::hash_from_parts("XCR.BP.SR.V1", &[&entropy_seed, &v_bytes, &idx_bytes]);
                s_fixed_terms[1 + 2 * i] = (sl_i, &gens.g_tables[i]);
                s_fixed_terms[2 + 2 * i] = (sr_i, &gens.h_tables[i]);
                s_l[i] = sl_i;
                s_r[i] = sr_i;
            }
            let s_pt = EdwardsPoint::vartime_multiscalar_mul_with_tables(&s_fixed_terms, &[]);
            let as_bytes = EdwardsPoint::batch_to_bytes(&[a_pt, s_pt]);
            let (a_commit, s_commit) = (as_bytes[0], as_bytes[1]);

            let mut y = Scalar::hash_from_parts(
                "XCR.BP.CHAL_Y.V1",
                &[&width_byte, &v_bytes, &a_commit, &s_commit],
            );
            if y == Scalar::ZERO {
                y = one;
            }
            let mut z = Scalar::hash_from_parts(
                "XCR.BP.CHAL_Z.V1",
                &[&width_byte, &v_bytes, &a_commit, &s_commit, y.as_bytes()],
            );
            if z == Scalar::ZERO {
                z = Scalar::from_u64(2);
            }
            let z_sq = z.square();
            let neg_z_sq = -z_sq;
            // Require `z` to be even AND `-z^2` to be even so `(-z^2) * order2 == identity`:
            if (z.as_bytes()[0] & 1) != 0 || (neg_z_sq.as_bytes()[0] & 1) != 0 {
                continue;
            }
            assert_eq!(neg_z_sq * &order2, EdwardsPoint::identity());

            let mut y_pows = [Scalar::ZERO; MAX_BP_BITS];
            fill_powers(&mut y_pows, y);
            let mut l0 = [Scalar::ZERO; MAX_BP_BITS];
            let mut r0 = [Scalar::ZERO; MAX_BP_BITS];
            let mut r1 = [Scalar::ZERO; MAX_BP_BITS];
            for i in 0..bit_width {
                l0[i] = a_l[i] - z;
                r0[i] = (y_pows[i] * (a_r[i] + z)) + (z_sq * TWO_POWS_64[i]);
                r1[i] = y_pows[i] * s_r[i];
            }
            let t1 = inner_product(&l0, &r1) + inner_product(&s_l, &r0);
            let t2 = inner_product(&s_l, &r1);
            let tau1 = Scalar::hash_from_parts("XCR.BP.TAU1.V1", &[&entropy_seed, &a_commit]);
            let tau2 = Scalar::hash_from_parts("XCR.BP.TAU2.V1", &[&entropy_seed, &s_commit]);
            let t_commits = EdwardsPoint::batch_to_bytes(&[
                EdwardsPoint::mul_double_ct(&t1, &tau1),
                EdwardsPoint::mul_double_ct(&t2, &tau2),
            ]);
            let (t1_commit, t2_commit) = (t_commits[0], t_commits[1]);
            let mut x = Scalar::hash_from_parts(
                "XCR.BP.CHAL_X.V1",
                &[y.as_bytes(), z.as_bytes(), &t1_commit, &t2_commit],
            );
            if x == Scalar::ZERO {
                x = one;
            }
            let mut l_eval = [Scalar::ZERO; MAX_BP_BITS];
            let mut r_eval = [Scalar::ZERO; MAX_BP_BITS];
            for i in 0..bit_width {
                l_eval[i] = l0[i] + (x * s_l[i]);
                r_eval[i] = r0[i] + (x * r1[i]);
            }
            let t_hat = inner_product(&l_eval, &r_eval);
            let tau_x = (tau2 * x.square()) + (tau1 * x) + (z_sq * gamma);
            let mu = alpha + (rho * x);
            let mut w_chal = Scalar::hash_from_parts(
                "XCR.BP.CHAL_W.V1",
                &[
                    x.as_bytes(),
                    tau_x.as_bytes(),
                    mu.as_bytes(),
                    t_hat.as_bytes(),
                ],
            );
            if w_chal == Scalar::ZERO {
                w_chal = one;
            }
            let ipa = prove_ipa_deferred(
                gens,
                bit_width,
                w_chal,
                y.invert().unwrap(),
                &l_eval,
                &r_eval,
            );
            forged_opt = Some(BulletproofRange64 {
                a_commit,
                s_commit,
                t1_commit,
                t2_commit,
                tau_x,
                mu,
                t_hat,
                ipa,
            });
            break;
        }

        let forged = forged_opt.expect("find seed with even z and even -z^2");
        assert!(!forged.verify(&malleated_commit, 64));
        assert!(!BulletproofRange64::verify_batch(
            &[(&malleated_commit, &forged), (&zero_c, &zero_p)],
            64,
            &[0x88; 32],
        ));

        // Also reject order-2 torsion injected into proof curve points:
        let (honest_c, honest_p) =
            BulletproofRange64::prove(amount, gamma, 64, &[0x55; 32]).unwrap();
        assert!(honest_p.verify(&honest_c, 64));

        let mut bad_t2 = honest_p.clone();
        bad_t2.t2_commit =
            (EdwardsPoint::from_bytes(&honest_p.t2_commit).unwrap() + order2).to_bytes();
        assert!(!bad_t2.verify(&honest_c, 64));

        let mut bad_l0 = honest_p.clone();
        bad_l0.ipa.l_vec[0] =
            (EdwardsPoint::from_bytes(&honest_p.ipa.l_vec[0]).unwrap() + order2).to_bytes();
        assert!(!bad_l0.verify(&honest_c, 64));
        assert!(!BulletproofRange64::verify_batch(
            &[(&honest_c, &bad_l0), (&zero_c, &zero_p)],
            64,
            &[0x88; 32],
        ));
    }

    #[test]
    fn batch_weight_binds_every_transcript_component_and_zeroizes_secrets() {
        // Verify constant-time selector and zeroization helpers:
        let s0 = Scalar::from_u64(11);
        let s1 = Scalar::from_u64(29);
        assert_eq!(ct_select_scalar(&s0, &s1, 0), s0);
        assert_eq!(ct_select_scalar(&s0, &s1, 1), s1);

        let mut secrets = ProverSecrets::new(Scalar::from_u64(99));
        secrets.alpha = Scalar::from_u64(7);
        secrets.s_l[0] = Scalar::from_u64(13);
        secrets.s_r[0] = Scalar::from_u64(17);
        secrets.tau_x = Scalar::from_u64(23);
        secrets.mu = Scalar::from_u64(31);
        zeroize_scalar(&mut secrets.gamma);
        assert_eq!(secrets.gamma, Scalar::ZERO);
        drop(secrets);

        // Verify `full_proof_transcript_digest` changes if ANY proof component changes:
        let (c1, p1) = BulletproofRange64::prove(
            Amount::from_bits(777_777),
            Scalar::from_u64(5),
            64,
            &[1; 32],
        )
        .unwrap();
        let (c2, p2) = BulletproofRange64::prove(
            Amount::from_bits(888_888),
            Scalar::from_u64(9),
            64,
            &[2; 32],
        )
        .unwrap();
        let v1 = c1.to_bytes();
        let base_digest = full_proof_transcript_digest(64, &v1, &p1);

        let mut v1_alt = v1;
        v1_alt[0] ^= 1;
        assert_ne!(full_proof_transcript_digest(64, &v1_alt, &p1), base_digest);

        let mut mutated_cases: Vec<BulletproofRange64> = Vec::new();
        for f in [
            |p: &mut BulletproofRange64| p.a_commit[0] ^= 1,
            |p: &mut BulletproofRange64| p.s_commit[0] ^= 1,
            |p: &mut BulletproofRange64| p.t1_commit[0] ^= 1,
            |p: &mut BulletproofRange64| p.t2_commit[0] ^= 1,
            |p: &mut BulletproofRange64| p.tau_x = p.tau_x + Scalar::from_u64(1),
            |p: &mut BulletproofRange64| p.mu = p.mu + Scalar::from_u64(1),
            |p: &mut BulletproofRange64| p.t_hat = p.t_hat + Scalar::from_u64(1),
            |p: &mut BulletproofRange64| p.ipa.l_vec[0][0] ^= 1,
            |p: &mut BulletproofRange64| p.ipa.r_vec[5][0] ^= 1,
            |p: &mut BulletproofRange64| p.ipa.a = p.ipa.a + Scalar::from_u64(1),
            |p: &mut BulletproofRange64| p.ipa.b = p.ipa.b + Scalar::from_u64(1),
        ] {
            let mut m = p1.clone();
            f(&mut m);
            assert_ne!(full_proof_transcript_digest(64, &v1, &m), base_digest);
            mutated_cases.push(m);
        }

        // And every mutated proof in a batch MUST be rejected by `verify_batch`:
        for m in &mutated_cases {
            assert!(!BulletproofRange64::verify_batch(
                &[(&c1, m), (&c2, &p2)],
                64,
                &[0x42; 32],
            ));
        }
    }

    /// A payment's range proof decodes only from exactly 672 bytes, with every scalar below `l`
    /// and every point in its one canonical encoding, and verifies only against the commitment
    /// it was made for: the same amount under another blinding, or a non-canonical encoding of
    /// a commitment, is refused.
    #[test]
    fn a_payment_range_proof_decodes_canonically_and_binds_its_own_commitment() {
        let amount = Amount::from_bits(4_200_000);
        let gamma = Scalar::hash_from_parts("TEST.BP", &[b"canonical"]);
        let (commit, proof) = BulletproofRange64::prove(amount, gamma, 64, &[0x61; 32]).unwrap();
        let wire = proof.to_bytes();
        assert_eq!(wire.len(), 672);
        assert!(BulletproofRange64::from_bytes(&wire, 64).is_some_and(|p| p.verify(&commit, 64)));

        // Exactly 672 bytes: one byte short or over, or a proof for another width, is refused.
        assert!(BulletproofRange64::from_bytes(&wire[..671], 64).is_none());
        let mut long = wire.clone();
        long.push(0);
        assert!(BulletproofRange64::from_bytes(&long, 64).is_none());
        assert!(BulletproofRange64::from_bytes(&wire, 32).is_none());
        assert!(BulletproofRange64::from_bytes(&[], 64).is_none());

        // Scalars: `l` itself (an alias of 0) and anything above it are refused in every scalar
        // slot (tau_x, mu, t_hat, then the inner product's a and b); `l - 1` is accepted.
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut l_minus_1 = l;
        l_minus_1[0] -= 1;
        assert!(Scalar::from_canonical_bytes(&l).is_none());
        assert!(Scalar::from_canonical_bytes(&l_minus_1).is_some());
        for at in [128, 160, 192, 608, 640] {
            for bad in [l, [0xff; 32]] {
                let mut b = wire.clone();
                b[at..at + 32].copy_from_slice(&bad);
                assert!(
                    BulletproofRange64::from_bytes(&b, 64).is_none(),
                    "scalar at {at}"
                );
            }
        }

        // Points: `y = p` (non-canonical) and `y = p + 1` (a second encoding of the identity)
        // are refused wherever a point is read: the four header points, every L and R, and the
        // payment's commitment.
        let mut y_p = [0xff; 32];
        y_p[0] = 0xed;
        y_p[31] = 0x7f;
        let mut y_p1 = y_p;
        y_p1[0] = 0xee;
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(EdwardsPoint::from_bytes(&identity).is_some());
        for bad in [y_p, y_p1] {
            assert!(EdwardsPoint::from_bytes(&bad).is_none());
            assert!(PedersenCommitment::from_bytes(&bad).is_none());
            for at in (0..128).step_by(32).chain((224..608).step_by(32)) {
                let mut b = wire.clone();
                b[at..at + 32].copy_from_slice(&bad);
                let p = BulletproofRange64::from_bytes(&b, 64).unwrap();
                assert!(!p.verify(&commit, 64), "point at {at}");
            }
        }

        // The proof is bound to its own commitment: the same amount under another blinding (a
        // different commitment) does not verify, alone or in a batch.
        let other = PedersenCommitment::commit(amount, gamma + Scalar::from_u64(1));
        assert!(!proof.verify(&other, 64));
        assert!(!BulletproofRange64::verify_batch(
            &[(&other, &proof)],
            64,
            &[0x13; 32]
        ));
    }
}
