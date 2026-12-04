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

//! End-to-end STARK tests: honest proofs verify; false statements, tampered proofs and
//! mismatched statements are refused.

use xcr_stark::{
    Air, Boundary, FieldElement, Fp, StarkError, StarkParams, StarkProof, VerifyError, prove,
    verify,
};

const PARAMS: StarkParams = StarkParams::DEFAULT;

/// `(a, b) -> (b, a + b)` from `(1, 1)`; the public output is `b` in the last row.
struct Fib {
    rows: usize,
    output: Fp,
    /// A cheating prover's AIR: same statement, but it ignores the transition rule.
    lax: bool,
}

impl Air for Fib {
    fn id(&self) -> &'static str {
        "xcr-stark-test-fib"
    }
    fn width(&self) -> usize {
        2
    }
    fn trace_rows(&self) -> usize {
        self.rows
    }
    fn constraint_degree(&self) -> usize {
        1
    }
    fn num_constraints(&self) -> usize {
        2
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], _: &[E], out: &mut [E]) {
        if self.lax {
            out.fill(E::ZERO);
            return;
        }
        out[0] = next[0] - cur[1];
        out[1] = next[1] - cur[0] - cur[1];
    }
    fn boundaries(&self) -> Vec<Boundary> {
        vec![
            Boundary {
                column: 0,
                row: 0,
                value: Fp::ONE,
            },
            Boundary {
                column: 1,
                row: 0,
                value: Fp::ONE,
            },
            Boundary {
                column: 1,
                row: self.rows - 1,
                value: self.output,
            },
        ]
    }
    fn public_inputs(&self) -> Vec<u8> {
        let mut v = (self.rows as u64).to_le_bytes().to_vec();
        v.extend_from_slice(&self.output.value().to_le_bytes());
        v
    }
}

fn fib_trace(rows: usize) -> Vec<Vec<Fp>> {
    let (mut a, mut b) = (vec![Fp::ONE], vec![Fp::ONE]);
    for i in 1..rows {
        let (pa, pb) = (a[i - 1], b[i - 1]);
        a.push(pb);
        b.push(pa + pb);
    }
    vec![a, b]
}

/// `x -> x^3 + k_r` with round constants `k` in a public periodic column (degree 3).
struct Cube {
    rows: usize,
    input: Fp,
    output: Fp,
}

const ROUND: [u64; 8] = [3, 1, 4, 1, 5, 9, 2, 6];

impl Air for Cube {
    fn id(&self) -> &'static str {
        "xcr-stark-test-cube"
    }
    fn width(&self) -> usize {
        1
    }
    fn trace_rows(&self) -> usize {
        self.rows
    }
    fn constraint_degree(&self) -> usize {
        3
    }
    fn num_constraints(&self) -> usize {
        1
    }
    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        vec![ROUND.iter().map(|&k| Fp::new(k)).collect()]
    }
    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], per: &[E], out: &mut [E]) {
        out[0] = next[0] - cur[0] * cur[0] * cur[0] - per[0];
    }
    fn boundaries(&self) -> Vec<Boundary> {
        vec![
            Boundary {
                column: 0,
                row: 0,
                value: self.input,
            },
            Boundary {
                column: 0,
                row: self.rows - 1,
                value: self.output,
            },
        ]
    }
    fn public_inputs(&self) -> Vec<u8> {
        [self.input.value(), self.output.value()]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect()
    }
}

fn cube_trace(rows: usize, input: Fp) -> Vec<Fp> {
    let mut x = vec![input];
    for r in 0..rows - 1 {
        let v = x[r];
        x.push(v * v * v + Fp::new(ROUND[r % 8]));
    }
    x
}

/// XCR-21: the consensus parameters give at least 100 bits of *proven* soundness (Johnson
/// regime, `xcr_stark::soundness`), not only conjectured bits; the previous set did not.
#[test]
fn default_parameters_have_100_proven_bits() {
    assert_eq!(PARAMS.conjectured_security_bits(), 36 * 5 + 20);
    let air = Fib {
        rows: 100,
        output: Fp::ZERO,
        lax: false,
    };
    let r = PARAMS.proven_security(&air).unwrap();
    assert!(r.proven_bits >= 100.0, "{r:?}");
    assert!(r.query_bits_without_grinding >= 80.0, "{r:?}");

    let old = StarkParams {
        blowup: 16,
        queries: 27,
        grinding_bits: 20,
        ..PARAMS
    };
    assert_eq!(old.conjectured_security_bits(), 128);
    assert!(old.proven_security(&air).unwrap().proven_bits < 80.0);

    // More queries raise the bound.
    let more = StarkParams {
        queries: PARAMS.queries + 4,
        ..PARAMS
    };
    assert!(more.proven_security(&air).unwrap().proven_bits > r.proven_bits);
}

#[test]
fn honest_proofs_verify_and_round_trip() {
    let trace = fib_trace(100);
    let air = Fib {
        rows: 100,
        output: trace[1][99],
        lax: false,
    };
    let proof = prove(&air, &trace, &PARAMS, [1; 32]).unwrap();
    assert_eq!(verify(&air, &proof, &PARAMS), Ok(()));

    let bytes = proof.to_bytes();
    let back = StarkProof::from_bytes(&bytes).unwrap();
    assert_eq!(back, proof);
    assert_eq!(verify(&air, &back, &PARAMS), Ok(()));
    eprintln!("fib proof (100 rows): {} bytes", bytes.len());

    // Fresh prover randomness gives a different proof of the same statement; both verify.
    let other = prove(&air, &trace, &PARAMS, [2; 32]).unwrap();
    assert_ne!(other.trace_root, proof.trace_root);
    assert_ne!(other.ood_trace, proof.ood_trace);
    assert_eq!(verify(&air, &other, &PARAMS), Ok(()));
}

#[test]
fn periodic_degree_three_air_verifies() {
    let input = Fp::new(12345);
    let x = cube_trace(300, input);
    let air = Cube {
        rows: 300,
        input,
        output: x[299],
    };
    let proof = prove(&air, std::slice::from_ref(&x), &PARAMS, [3; 32]).unwrap();
    assert_eq!(verify(&air, &proof, &PARAMS), Ok(()));

    // The same proof does not verify a different claimed output.
    let wrong = Cube {
        rows: 300,
        input,
        output: x[299] + Fp::ONE,
    };
    assert!(verify(&wrong, &proof, &PARAMS).is_err());
}

#[test]
fn the_prover_refuses_a_trace_that_breaks_the_rules() {
    let mut trace = fib_trace(64);
    let air = Fib {
        rows: 64,
        output: trace[1][63],
        lax: false,
    };
    trace[0][30] += Fp::ONE;
    assert_eq!(
        prove(&air, &trace, &PARAMS, [4; 32]).unwrap_err(),
        StarkError::ConstraintsNotSatisfied
    );
    let wrong_output = Fib {
        rows: 64,
        output: Fp::new(7),
        lax: false,
    };
    assert_eq!(
        prove(&wrong_output, &fib_trace(64), &PARAMS, [4; 32]).unwrap_err(),
        StarkError::ConstraintsNotSatisfied
    );
}

#[test]
fn a_cheating_prover_cannot_prove_a_false_statement() {
    // The cheater claims output 7 and builds a trace that meets every boundary but breaks the
    // Fibonacci rule, then runs the protocol honestly with constraints switched off.
    let rows = 64;
    let mut trace = fib_trace(rows);
    trace[1][rows - 1] = Fp::new(7);
    let lax = Fib {
        rows,
        output: Fp::new(7),
        lax: true,
    };
    let proof = prove(&lax, &trace, &PARAMS, [5; 32]).unwrap();
    assert_eq!(verify(&lax, &proof, &PARAMS), Ok(()));
    let real = Fib {
        rows,
        output: Fp::new(7),
        lax: false,
    };
    assert_eq!(
        verify(&real, &proof, &PARAMS),
        Err(VerifyError::OodMismatch)
    );
}

#[test]
fn proofs_are_bound_to_their_statement_and_parameters() {
    let trace = fib_trace(80);
    let air = Fib {
        rows: 80,
        output: trace[1][79],
        lax: false,
    };
    let proof = prove(&air, &trace, &PARAMS, [6; 32]).unwrap();
    let fewer_queries = StarkParams {
        queries: 20,
        ..PARAMS
    };
    assert!(verify(&air, &proof, &fewer_queries).is_err());
    let less_work = StarkParams {
        grinding_bits: 8,
        ..PARAMS
    };
    assert!(verify(&air, &proof, &less_work).is_err());
    let shorter = Fib {
        rows: 79,
        output: trace[1][79],
        lax: false,
    };
    assert!(verify(&shorter, &proof, &PARAMS).is_err());
}

#[test]
fn every_tampered_byte_is_caught() {
    let trace = fib_trace(40);
    let air = Fib {
        rows: 40,
        output: trace[1][39],
        lax: false,
    };
    let bytes = prove(&air, &trace, &PARAMS, [7; 32]).unwrap().to_bytes();
    let mut checked = 0;
    for pos in (0..bytes.len())
        .step_by(97)
        .chain([0, 40, 100, bytes.len() - 1])
    {
        let mut bad = bytes.clone();
        bad[pos] ^= 0x01;
        if let Some(p) = StarkProof::from_bytes(&bad) {
            assert!(verify(&air, &p, &PARAMS).is_err(), "byte {pos} not bound");
            checked += 1;
        }
    }
    assert!(checked > 100, "only {checked} tampered proofs decoded");
    assert!(StarkProof::from_bytes(&bytes[..bytes.len() - 1]).is_none());
}
