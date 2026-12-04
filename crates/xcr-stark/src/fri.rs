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

//! FRI folding shared by prover and verifier.
//!
//! A layer of size `S` folded by arity `F` is grouped into `S / F` cosets: coset (leaf) `j`
//! holds the values at positions `j + t S / F` for `t < F`, which are the points `x zeta^t`
//! with `x = offset w^j` and `zeta` an `F`-th root of unity. Folding writes
//! `f(X) = sum_i X^i f_i(X^F)` and outputs `sum_i beta^i f_i(x^F)`, the next layer's value at
//! position `j`.

use crate::field::{FieldElement, Fp, Fp3};
use crate::par::par_ranges;
use crate::poly::{domain_root, eval, intt};

const INV_TWO: Fp = Fp::new(2).inverse();

#[inline]
fn fold_coset_with_inv(values: &[Fp3], x_inv: Fp, beta: Fp3) -> Fp3 {
    let pt = beta.mul_base(x_inv);
    match values.len() {
        2 => {
            let c0 = (values[0] + values[1]).mul_base(INV_TWO);
            let c1 = (values[0] - values[1]).mul_base(INV_TWO);
            c0 + c1 * pt
        }
        n if n <= 8 => {
            let mut buf = [Fp3::ZERO; 8];
            let c = &mut buf[..n];
            c.copy_from_slice(values);
            intt(c, domain_root(n));
            eval(c, pt)
        }
        n if n <= 16 => {
            let mut buf = [Fp3::ZERO; 16];
            let c = &mut buf[..n];
            c.copy_from_slice(values);
            intt(c, domain_root(n));
            eval(c, pt)
        }
        n => {
            let mut c = values.to_vec();
            intt(&mut c, domain_root(n));
            eval(&c, pt)
        }
    }
}

/// Folds one coset (values at `x zeta^t`, `t = 0..F`) with challenge `beta`.
#[inline]
pub fn fold_coset(values: &[Fp3], x: Fp, beta: Fp3) -> Fp3 {
    // c_i = x^i f_i(x^F); evaluate sum_i c_i (beta / x)^i.
    fold_coset_with_inv(values, x.inverse(), beta)
}

/// Folds a whole layer (on the coset `offset <root>`) by `arity` using stack buffers.
pub fn fold_layer(layer: &[Fp3], arity: usize, offset: Fp, root: Fp, beta: Fp3) -> Vec<Fp3> {
    let cosets = layer.len() / arity;
    let offset_inv = offset.inverse();
    let root_inv = root.inverse();

    par_ranges(cosets, 512, |range| {
        let mut x_inv = offset_inv * root_inv.pow(range.start as u64);
        let mut out = Vec::with_capacity(range.len());
        if arity <= 8 {
            let mut coset = [Fp3::ZERO; 8];
            for j in range {
                for (t, slot) in coset[..arity].iter_mut().enumerate() {
                    *slot = layer[j + t * cosets];
                }
                out.push(fold_coset_with_inv(&coset[..arity], x_inv, beta));
                x_inv *= root_inv;
            }
        } else if arity <= 16 {
            let mut coset = [Fp3::ZERO; 16];
            for j in range {
                for (t, slot) in coset[..arity].iter_mut().enumerate() {
                    *slot = layer[j + t * cosets];
                }
                out.push(fold_coset_with_inv(&coset[..arity], x_inv, beta));
                x_inv *= root_inv;
            }
        } else {
            let mut coset = vec![Fp3::ZERO; arity];
            for j in range {
                for (t, slot) in coset.iter_mut().enumerate() {
                    *slot = layer[j + t * cosets];
                }
                out.push(fold_coset_with_inv(&coset, x_inv, beta));
                x_inv *= root_inv;
            }
        }
        out
    })
}

/// Leaf `j` of a layer folded by `arity`: its coset, in order.
pub fn coset_values(layer: &[Fp3], arity: usize, j: usize) -> Vec<Fp3> {
    let cosets = layer.len() / arity;
    (0..arity).map(|t| layer[j + t * cosets]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::GENERATOR;
    use crate::poly::{coset_evaluate, coset_interpolate};

    #[test]
    fn folding_a_low_degree_layer_gives_a_low_degree_layer() {
        for arity in [2usize, 4, 8, 16] {
            let degree = 64;
            let coeffs: Vec<Fp3> = (0..degree as u64)
                .map(|i| Fp3::new(Fp::new(i * 7 + 1), Fp::new(i), Fp::new(3)))
                .collect();
            let size = degree * 8;
            let layer = coset_evaluate(&coeffs, GENERATOR, size);
            let beta = Fp3::new(Fp::new(5), Fp::new(11), Fp::new(13));
            let folded = fold_layer(&layer, arity, GENERATOR, domain_root(size), beta);
            let next = coset_interpolate(&folded, GENERATOR.pow(arity as u64));
            assert!(
                next[degree / arity..].iter().all(|c| *c == Fp3::ZERO),
                "arity {arity}"
            );
            // ...and equals sum_i beta^i f_i, computed from the coefficients directly.
            let mut expect = vec![Fp3::ZERO; degree / arity];
            let mut bp = Fp3::ONE;
            for i in 0..arity {
                for (k, e) in expect.iter_mut().enumerate() {
                    *e += bp * coeffs[k * arity + i];
                }
                bp *= beta;
            }
            assert_eq!(&next[..degree / arity], &expect[..]);
        }
    }
}
