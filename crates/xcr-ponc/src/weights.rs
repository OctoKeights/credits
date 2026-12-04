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

//! The zk-fold work function and the canonical weight a share earns.

use xcr_crypto::{SHA256_IV, domain_hash, sha256_compress_words};
use xcr_types::{Address, EpochId, Hash32};

use crate::difficulty::{digest_difficulty_q8, extract_post_one_frac8};
use crate::share::DIFFICULTY_Q8_ONE_BIT;

/// Pre-hashes the epoch-fixed ZK folding context (`epoch`, `epoch_seed`, `author`, `state_root`,
/// `verified_tx_count`) into a 32-byte seed passed to GPU (`wgpu` / headless OpenCL) workgroups.
pub fn zk_fold_context_hash(
    epoch: EpochId,
    epoch_seed: &Hash32,
    author: &Address,
    state_root: &Hash32,
    verified_tx_count: u32,
    signal_bits: u32,
) -> Hash32 {
    domain_hash(
        "XCR.PONC.ZK_FOLD_CTX.V3",
        &[
            &epoch.0.to_le_bytes(),
            epoch_seed.as_bytes(),
            author.as_bytes(),
            state_root.as_bytes(),
            &verified_tx_count.to_le_bytes(),
            &signal_bits.to_le_bytes(),
        ],
    )
}

/// Executes the 8-round single-block RFC 6234 SHA-256 recursive state-folding function.
///
/// Bit-identical across pure `std` Rust (`xcr-ponc`), headless Linux OpenCL (`xcr-gpu-sys`),
/// and consumer desktop `wgpu` WGSL compute shaders (`xcr-desktop`):
/// - Round `0` hashes the 40-byte (`320`-bit) message `context_hash[0..32] || zk_nonce.to_be_bytes()`.
/// - Rounds `1..8` recursively hash the 36-byte (`288`-bit) message `prev_digest[0..32] || r.to_be_bytes()`.
#[inline]
pub fn execute_zk_fold_from_context(context_hash: &Hash32, zk_nonce: u64) -> Hash32 {
    let ctx_bytes = context_hash.as_bytes();
    let mut w = [0u32; 16];
    for (dst, chunk) in w[..8].iter_mut().zip(ctx_bytes.as_chunks::<4>().0.iter()) {
        *dst = u32::from_be_bytes(*chunk);
    }
    w[8] = (zk_nonce >> 32) as u32;
    w[9] = zk_nonce as u32;
    w[10] = 0x8000_0000;
    w[15] = 320; // 40 bytes * 8 bits

    let mut state = SHA256_IV;
    sha256_compress_words(&mut state, &mut w);

    for r in 1u32..8u32 {
        w[..8].copy_from_slice(&state);
        w[8] = r;
        w[9] = 0x8000_0000;
        w[10..15].fill(0);
        w[15] = 288; // 36 bytes * 8 bits
        state = SHA256_IV;
        sha256_compress_words(&mut state, &mut w);
    }

    let mut out = [0u8; 32];
    for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *dst = word.to_be_bytes();
    }
    Hash32::from_bytes(out)
}

/// Evaluates the full `RecursiveZkState` folding digest for a given epoch context and `zk_nonce`.
pub fn execute_zk_fold_vm(
    epoch: EpochId,
    epoch_seed: &Hash32,
    author: &Address,
    state_root: &Hash32,
    verified_tx_count: u32,
    zk_nonce: u64,
    signal_bits: u32,
) -> Hash32 {
    let ctx = zk_fold_context_hash(
        epoch,
        epoch_seed,
        author,
        state_root,
        verified_tx_count,
        signal_bits,
    );
    execute_zk_fold_from_context(&ctx, zk_nonce)
}

/// Computes the cryptographically proven Share-DAG weight of a `RecursiveZkState` proof.
///
/// Returns `0` when `verified_tx_count == 0` (ensuring GPUs idle at `0W` when no transactions are
/// processed) or when `proof_digest.leading_zeros() < min_zk_zero_bits`. Otherwise scales jointly
/// with real verified transaction demand (`150 + 8 * tx_count`) and GPU proof compression depth.
pub fn canonical_zk_share_weight(
    proof_digest: &Hash32,
    verified_tx_count: u32,
    min_zk_zero_bits: u32,
) -> u64 {
    if verified_tx_count == 0 {
        return 0;
    }
    let z = proof_digest.leading_zeros();
    if z < min_zk_zero_bits {
        return 0;
    }
    let bonus_z = (z - min_zk_zero_bits).min(12);
    let top64 = u64::from_be_bytes(proof_digest.0[0..8].try_into().unwrap());
    let denom = if z < 64 {
        (((top64 << z) >> 55) as u128).clamp(256, 511)
    } else {
        256
    };
    let tx_factor = 150u128 + (verified_tx_count.min(10_000) as u128) * 8;
    let numer = (tx_factor * 256u128) << bonus_z;
    (numer / denom).max(1) as u64
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest against a
/// fractional `Q8.8` difficulty floor (`min_difficulty_q8`), normalizing excess zero bits relative
/// to `(min_difficulty_q8 / 256).saturating_sub(10)` so century-scale difficulty growth beyond 36
/// leading zero bits never hits a flat ceiling or overflows `u64`.
///
/// For `min_difficulty_q8 == min_zero_bits * 256` with `min_zero_bits <= 10` and `z < 64`, this
/// produces bit-for-bit identical weights to [`canonical_cpu_share_weight`].
pub fn canonical_cpu_share_weight_at_q8(digest: &Hash32, min_difficulty_q8: u32) -> u64 {
    if digest_difficulty_q8(digest) < min_difficulty_q8 {
        return 0;
    }
    let z = digest.leading_zeros();
    let base_z = (min_difficulty_q8 / DIFFICULTY_Q8_ONE_BIT).saturating_sub(10);
    let rel_z = z.saturating_sub(base_z).min(36);
    let denom = if z < 64 {
        let top64 = u64::from_be_bytes(digest.0[0..8].try_into().unwrap());
        (((top64 << z) >> 55) as u128).clamp(256, 511)
    } else {
        (256 + extract_post_one_frac8(digest, z)) as u128
    };
    let numer = (100u128 * 256u128) << rel_z;
    (numer / denom).max(1) as u64
}

/// Computes the cryptographically proven computational weight of a `CpuVm` digest.
///
/// Uses the exact leading-zero count `z` plus an 8-bit sub-bit mantissa (`denom in [256, 511]`)
/// so share weight scales smoothly and strictly monotonically with hash difficulty (`E[W] ∝ Hashes`)
/// without discrete `2x` cliff jumps, and cannot be forged without computing `execute_ponc_vm`.
pub fn canonical_cpu_share_weight(digest: &Hash32, min_zero_bits: u32) -> u64 {
    canonical_cpu_share_weight_at_q8(digest, min_zero_bits.saturating_mul(DIFFICULTY_Q8_ONE_BIT))
}
