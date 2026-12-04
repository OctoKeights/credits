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

//! Statistical constant-time tests in the style of dudect ("Dude, is my code constant time?",
//! Reparaz, Balasch and Verbauwhede, 2017), with no dependencies.
//!
//! Each target runs one secret-handling operation many times. Before each measurement it picks
//! one of two input classes at random: class 0 is a fixed secret (or a fixed kind of input) and
//! class 1 a fresh random one. Inputs of both classes are prepared the same way, before the
//! clock starts. Welch's t-test then compares the two timing distributions, on all samples and
//! after cropping the slowest ones at several percentiles (which drops interrupts and other
//! noise). If the running time does not depend on the secret, |t| stays small however many
//! samples are taken; a dependence makes |t| grow with the square root of the sample count.
//!
//! What a pass means: no timing difference was found at this sample size, on this machine, with
//! this compiler. It is evidence, not a proof of constant time. It cannot see a cache or branch
//! predictor leak that does not change the average time, or one that only shows on another CPU
//! or compiler. The independent audit and code review cover those (docs/TESTING.md).
//!
//! Not measured here, on purpose: key generation for ML-KEM and ML-DSA. Their running time
//! depends on rejection sampling that FIPS 203 and FIPS 204 allow (on the public seed `rho`,
//! and on discarded nibbles of the secret seed), so a fixed-versus-random test of key
//! generation would flag that allowed variation and nothing else.
//!
//! ```text
//! cargo run --release -p xcr-bench-fuzz --bin ct_timing -- [--samples N] [--threshold T]
//!     [--only NAME] [--seed S] [--list]
//! ```
//!
//! Exit status 1 if any target's largest |t| is above the threshold (default 10; dudect reads
//! |t| > 4.5 as a likely leak and |t| > 10 as a near-certain one) in two runs one after the
//! other, 2 on a usage error.
//!
//! It found one: LLVM's x86 cmov converter had turned the masked conditional subtraction in
//! ML-KEM's NTT into data-dependent branches, so decapsulation time depended on the decrypted
//! message (|t| about 70 at 15,000 samples). `ml_kem::csub_q` now hides its mask from the
//! optimizer, and the same targets give |t| < 3.

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use xcr_crypto::{
    EdwardsPoint, ML_DSA_65, ML_KEM_768, MlKemDecapsulationKey, Scalar, chacha20poly1305,
    ct_eq_slice, os_random_fill, schnorr_sign, sha3_256, x25519, x25519_basepoint,
};

/// xorshift64* for choosing classes and filling random inputs. Not for keys anyone uses.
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
    fn vec(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }
    fn scalar(&mut self) -> Scalar {
        Scalar::from_bytes_mod_order_wide(&self.bytes::<64>())
    }
}

/// `fixed` for class 0, `random` for class 1. Both are made before the choice, so preparing an
/// input of either class runs the same code and leaves the caches and branch predictors in the
/// same state (otherwise the harness measures its own preparation).
fn pick<T>(class: u8, fixed: T, random: T) -> T {
    if class == 0 { fixed } else { random }
}

/// One timing: the input class (0 or 1) and the time the operation took, in nanoseconds.
type Sample = (u8, f64);

/// Times `op` on `samples` inputs from `prepare`, each class chosen at random, after a warm-up
/// of a tenth as many that is thrown away. `reps` back-to-back runs on the same input make up
/// one measurement, for operations too short for the clock.
fn measure<I, R>(
    samples: usize,
    reps: usize,
    rng: &mut Rng,
    mut prepare: impl FnMut(u8, &mut Rng) -> I,
    mut op: impl FnMut(&mut I) -> R,
) -> Vec<Sample> {
    let warm_up = samples / 10;
    let mut out = Vec::with_capacity(samples);
    for i in 0..warm_up + samples {
        let class = (rng.next_u64() >> 63) as u8;
        let mut input = prepare(class, rng);
        let start = Instant::now();
        for _ in 0..reps {
            black_box(op(black_box(&mut input)));
        }
        let ns = start.elapsed().as_nanos() as f64;
        if i >= warm_up {
            out.push((class, ns));
        }
    }
    out
}

/// Welch's t statistic between the two classes over the samples no slower than `cut`.
fn welch_t(samples: &[Sample], cut: f64) -> Option<f64> {
    let (mut n, mut mean, mut m2) = ([0f64; 2], [0f64; 2], [0f64; 2]);
    for &(class, x) in samples.iter().filter(|s| s.1 <= cut) {
        let c = class as usize;
        n[c] += 1.0;
        let d = x - mean[c];
        mean[c] += d / n[c];
        m2[c] += d * (x - mean[c]);
    }
    if n[0] < 2.0 || n[1] < 2.0 {
        return None;
    }
    let se = (m2[0] / (n[0] - 1.0) / n[0] + m2[1] / (n[1] - 1.0) / n[1]).sqrt();
    (se > 0.0).then(|| (mean[0] - mean[1]) / se)
}

/// Percentiles at which the slowest samples are cropped (1.0 keeps them all).
const CROPS: [f64; 6] = [1.0, 0.99, 0.95, 0.90, 0.75, 0.50];

struct Outcome {
    max_t: f64,
    crop: f64,
    median_ns: [f64; 2],
}

fn analyse(samples: &[Sample]) -> Outcome {
    let mut sorted: Vec<f64> = samples.iter().map(|s| s.1).collect();
    sorted.sort_by(f64::total_cmp);
    let mut best = (0.0f64, 1.0f64);
    for p in CROPS {
        let cut = if p >= 1.0 {
            f64::INFINITY
        } else {
            sorted[((sorted.len() - 1) as f64 * p) as usize]
        };
        if let Some(t) = welch_t(samples, cut)
            && t.abs() > best.0.abs()
        {
            best = (t, p);
        }
    }
    let median = |class: u8| {
        let mut v: Vec<f64> = samples
            .iter()
            .filter(|s| s.0 == class)
            .map(|s| s.1)
            .collect();
        v.sort_by(f64::total_cmp);
        v.get(v.len() / 2).copied().unwrap_or(f64::NAN)
    };
    Outcome {
        max_t: best.0,
        crop: best.1,
        median_ns: [median(0), median(1)],
    }
}

/// A fresh valid ML-KEM-768 ciphertext to `ek` (class 0), or random bytes of the same length
/// (class 1, which decapsulation implicitly rejects). Both classes run the same encapsulation
/// first, so the code and data it leaves in the caches are the same for both.
fn valid_or_random_ciphertext(ek: &[u8], class: u8, rng: &mut Rng) -> Vec<u8> {
    let mut c = ML_KEM_768
        .encapsulate_internal(ek, &rng.bytes())
        .expect("valid key")
        .1;
    if class == 1 {
        rng.fill(&mut c);
    }
    c
}

/// One operation under test. `scale` shrinks the sample count for slow operations.
struct Target {
    name: &'static str,
    classes: &'static str,
    scale: f64,
    run: fn(usize, &mut Rng) -> Vec<Sample>,
}

const TARGETS: &[Target] = &[
    Target {
        name: "ct_eq_slice",
        classes: "32-byte tags: equal vs differing in the first byte",
        scale: 1.0,
        run: |n, rng| {
            measure(
                n,
                64,
                rng,
                |class, rng| {
                    let a = rng.bytes::<32>();
                    let mut b = a;
                    b[0] ^= class;
                    (a, b)
                },
                |(a, b)| ct_eq_slice(a, b),
            )
        },
    },
    Target {
        name: "chacha20poly1305_open",
        classes: "forged tag wrong in the first byte vs in the last byte",
        scale: 1.0,
        run: |n, rng| {
            let key = rng.bytes::<32>();
            let nonce = rng.bytes::<12>();
            let mut data = rng.vec(64);
            let tag = chacha20poly1305::seal_in_place(&key, &nonce, b"aad", &mut data);
            measure(
                n,
                8,
                rng,
                |class, _| {
                    let mut bad = tag;
                    bad[if class == 0 { 0 } else { 15 }] ^= 1;
                    (data.clone(), bad)
                },
                |(ct, bad)| chacha20poly1305::open_in_place(&key, &nonce, b"aad", ct, bad),
            )
        },
    },
    Target {
        name: "x25519",
        classes: "fixed vs random secret scalar, fixed peer key",
        scale: 1.0,
        run: |n, rng| {
            let peer = x25519_basepoint(&rng.bytes::<32>());
            let fixed = rng.bytes::<32>();
            measure(
                n,
                1,
                rng,
                |class, rng| pick(class, fixed, rng.bytes::<32>()),
                |s| x25519(s, &peer),
            )
        },
    },
    Target {
        name: "edwards_mul_basepoint",
        classes: "fixed vs random secret scalar (fixed-base table), then encoding",
        scale: 1.0,
        run: |n, rng| {
            let fixed = rng.scalar();
            measure(
                n,
                1,
                rng,
                |class, rng| pick(class, fixed, rng.scalar()),
                |s| EdwardsPoint::mul_basepoint_ct(s).to_bytes(),
            )
        },
    },
    Target {
        name: "edwards_mul_variable_base",
        classes: "fixed vs random secret scalar times a fixed point",
        scale: 1.0,
        run: |n, rng| {
            let point = EdwardsPoint::mul_basepoint_ct(&rng.scalar());
            let fixed = rng.scalar();
            measure(
                n,
                1,
                rng,
                |class, rng| pick(class, fixed, rng.scalar()),
                |s| (*s * &point).to_bytes(),
            )
        },
    },
    Target {
        name: "schnorr_sign",
        classes: "fixed vs random secret key, fixed message",
        scale: 1.0,
        run: |n, rng| {
            let message = rng.bytes::<32>();
            let key = |s: Scalar| (s, EdwardsPoint::mul_basepoint_ct(&s).to_bytes());
            let fixed = key(rng.scalar());
            measure(
                n,
                1,
                rng,
                |class, rng| pick(class, fixed, key(rng.scalar())),
                |(s, public)| schnorr_sign(s, public, &message),
            )
        },
    },
    Target {
        name: "ml_kem_768_decaps_validity",
        classes: "fixed key: valid ciphertext vs random (implicitly rejected) ciphertext",
        scale: 0.5,
        run: |n, rng| {
            let (ek, dk) = ML_KEM_768.keygen_internal(&rng.bytes(), &rng.bytes());
            measure(
                n,
                1,
                rng,
                |class, rng| valid_or_random_ciphertext(&ek, class, rng),
                |c| ML_KEM_768.decapsulate(&dk, c).expect("right lengths"),
            )
        },
    },
    Target {
        name: "ml_kem_768_decaps_prepared_validity",
        classes: "fixed prepared key: valid vs random (implicitly rejected) ciphertext",
        scale: 0.5,
        run: |n, rng| {
            let (ek, dk) = ML_KEM_768.keygen_internal(&rng.bytes(), &rng.bytes());
            let prepared = ML_KEM_768
                .prepare_decapsulation_key(&dk)
                .expect("valid key");
            measure(
                n,
                1,
                rng,
                |class, rng| valid_or_random_ciphertext(&ek, class, rng),
                |c| {
                    ML_KEM_768
                        .decapsulate_prepared(&prepared, c)
                        .expect("right lengths")
                },
            )
        },
    },
    Target {
        name: "ml_kem_768_decaps_message",
        classes: "fixed key: ciphertext of a fixed vs a random message m",
        scale: 0.5,
        run: |n, rng| {
            // Decapsulation re-encrypts the message it decrypts, so its running time must not
            // depend on that message (a secret when the ciphertext is an attacker's).
            let (ek, dk) = ML_KEM_768.keygen_internal(&rng.bytes(), &rng.bytes());
            let fixed = rng.bytes::<32>();
            measure(
                n,
                1,
                rng,
                |class, rng| {
                    let m = pick(class, fixed, rng.bytes());
                    ML_KEM_768
                        .encapsulate_internal(&ek, &m)
                        .expect("valid key")
                        .1
                },
                |c| ML_KEM_768.decapsulate(&dk, c).expect("right lengths"),
            )
        },
    },
    Target {
        name: "ml_kem_768_decaps_secret",
        classes: "fixed vs random secret vector s and z, same public key, random ciphertexts",
        scale: 0.5,
        run: |n, rng| {
            // dk = s (384·k bytes) ‖ ek ‖ H(ek) ‖ z (FIPS 203 Algorithm 16). Only H(ek) is
            // checked on decapsulation, so s and z can be any bytes: the secret part varies,
            // the public part (and the matrix sampled from it) does not. Neither s matches ek,
            // so both classes take the implicit-rejection path.
            let (ek, _) = ML_KEM_768.keygen_internal(&rng.bytes(), &rng.bytes());
            let s_len = 384 * 3;
            let dk_for = |s_and_z: &[u8]| {
                let mut dk = Vec::with_capacity(ML_KEM_768.decapsulation_key_bytes);
                dk.extend_from_slice(&s_and_z[..s_len]);
                dk.extend_from_slice(&ek);
                dk.extend_from_slice(&sha3_256(&ek));
                dk.extend_from_slice(&s_and_z[s_len..]);
                MlKemDecapsulationKey::from_bytes(&dk)
            };
            let fixed = rng.vec(s_len + 32);
            measure(
                n,
                1,
                rng,
                |class, rng| {
                    let secret = pick(class, fixed.clone(), rng.vec(s_len + 32));
                    let c = ML_KEM_768
                        .encapsulate_internal(&ek, &rng.bytes())
                        .expect("valid key")
                        .1;
                    (dk_for(&secret), c)
                },
                |(dk, c)| ML_KEM_768.decapsulate(dk, c).expect("right lengths"),
            )
        },
    },
    Target {
        name: "ml_dsa_65_sign",
        classes: "fixed vs random secret key, random message and hedging bytes",
        scale: 0.1,
        run: |n, rng| {
            // The number of signing attempts is random (FIPS 204 rejection sampling); with a
            // fresh message every time it follows the same distribution for every key, so a
            // key-dependent difference in the mean would still show.
            let fixed = ML_DSA_65.keygen_internal(&rng.bytes()).1;
            measure(
                n,
                1,
                rng,
                |class, rng| {
                    let random = ML_DSA_65.keygen_internal(&rng.bytes()).1;
                    let sk = pick(class, &fixed, &random).as_bytes().to_vec();
                    (sk, rng.bytes::<32>(), rng.bytes::<32>())
                },
                |(sk, message, rnd)| {
                    ML_DSA_65
                        .sign(sk, message, b"ct-timing", rnd)
                        .expect("valid key")
                },
            )
        },
    },
];

fn usage() -> ExitCode {
    eprintln!("usage: ct_timing [--samples N] [--threshold T] [--only NAME] [--seed S] [--list]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut samples = 50_000usize;
    let mut threshold = 10.0f64;
    let mut only: Option<String> = None;
    let mut seed: Option<u64> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next();
        match arg.as_str() {
            "--samples" => match value().and_then(|v| v.parse().ok()) {
                Some(v) => samples = v,
                None => return usage(),
            },
            "--threshold" => match value().and_then(|v| v.parse().ok()) {
                Some(v) => threshold = v,
                None => return usage(),
            },
            "--seed" => match value().and_then(|v| v.parse().ok()) {
                Some(v) => seed = Some(v),
                None => return usage(),
            },
            "--only" => match value() {
                Some(v) => only = Some(v),
                None => return usage(),
            },
            "--list" => {
                for t in TARGETS {
                    println!("{:<38} {}", t.name, t.classes);
                }
                return ExitCode::SUCCESS;
            }
            _ => return usage(),
        }
    }
    let seed = seed.unwrap_or_else(|| {
        let mut b = [0u8; 8];
        os_random_fill(&mut b);
        u64::from_le_bytes(b)
    });
    let mut rng = Rng(seed | 1);
    if cfg!(debug_assertions) {
        eprintln!("warning: a debug build; timings mean little. Use --release.");
    }
    println!("seed {seed}, {samples} samples (scaled per target), fail above |t| = {threshold}");
    println!(
        "{:<38} {:>8} {:>9} {:>6} {:>12} {:>12}  verdict",
        "target", "samples", "max |t|", "crop", "median ns 0", "median ns 1"
    );
    let mut failed = Vec::new();
    let mut ran = 0;
    for target in TARGETS {
        if only.as_deref().is_some_and(|o| !target.name.contains(o)) {
            continue;
        }
        ran += 1;
        let n = ((samples as f64 * target.scale) as usize).max(1_000);
        // A target above the threshold is measured once more on fresh inputs, and fails only
        // if it is above it again: a busy shared machine can push one run over, a real leak
        // shows every time.
        for attempt in 0..2 {
            let outcome = analyse(&(target.run)(n, &mut rng));
            let above = outcome.max_t.abs() > threshold;
            let verdict = match (above, attempt) {
                (true, 0) => "above, measuring again",
                (true, _) => "LEAK?",
                (false, _) if outcome.max_t.abs() > 4.5 => "watch",
                (false, _) => "ok",
            };
            println!(
                "{:<38} {:>8} {:>9.2} {:>5.0}% {:>12.0} {:>12.0}  {verdict}",
                target.name,
                n,
                outcome.max_t.abs(),
                outcome.crop * 100.0,
                outcome.median_ns[0],
                outcome.median_ns[1],
            );
            if !above {
                break;
            }
            if attempt == 1 {
                failed.push(target.name);
            }
        }
    }
    if ran == 0 {
        eprintln!("no target matches; --list shows them");
        return ExitCode::from(2);
    }
    if failed.is_empty() {
        println!("no timing difference above |t| = {threshold}");
        ExitCode::SUCCESS
    } else {
        println!("timing differs between classes for: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}
