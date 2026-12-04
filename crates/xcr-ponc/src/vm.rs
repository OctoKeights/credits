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

//! The PoNC work function: the small virtual machine a share's proof of work runs.

use core::cell::RefCell;
use xcr_crypto::domain_hash;
use xcr_types::{Address, Hash32};

thread_local! {
    /// The work function's scratch pad, reused across calls on a thread.
    pub(crate) static PONC_PAD: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// Memory-hard CPU virtual machine profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoncVmConfig {
    pub scratchpad_words: usize,
    pub rounds: u32,
}

impl PoncVmConfig {
    /// Production laptop/desktop L3-cache profile (`2 MiB = 262,144 u64 words`).
    pub const fn laptop_l3_profile() -> Self {
        Self {
            scratchpad_words: 262_144,
            rounds: 4_096,
        }
    }

    /// Fast deterministic devnet / CI test profile (`32 KiB = 4,096 u64 words`).
    pub const fn devnet_profile() -> Self {
        Self {
            scratchpad_words: 4_096,
            rounds: 256,
        }
    }
}

/// Executes the memory-hard randomized CPU virtual machine over a caller-supplied `scratchpad`
/// (`scratchpad.len() >= cfg.scratchpad_words.max(64).next_power_of_two()`) with zero allocations.
pub fn execute_ponc_vm_with_buf(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    cfg: &PoncVmConfig,
    scratchpad: &mut [u64],
) -> Hash32 {
    let words = cfg.scratchpad_words.max(64).next_power_of_two();
    if scratchpad.len() < words {
        let mut fallback = vec![0u64; words];
        return execute_ponc_vm_core(
            epoch_seed,
            worker,
            nonce,
            signal_bits,
            cfg.rounds,
            &mut fallback,
        );
    }
    execute_ponc_vm_core(
        epoch_seed,
        worker,
        nonce,
        signal_bits,
        cfg.rounds,
        &mut scratchpad[..words],
    )
}

pub(crate) fn execute_ponc_vm_core(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    rounds: u32,
    pad: &mut [u64],
) -> Hash32 {
    let mask = pad.len() - 1;
    let nonce_bytes = nonce.to_le_bytes();
    // The upgrade signal bits are part of the work, so no relaying node can change them.
    let signal_bytes = signal_bits.to_le_bytes();
    let init = domain_hash(
        "XCR.PONC.SCRATCH.V2",
        &[
            epoch_seed.as_bytes(),
            worker.as_bytes(),
            &nonce_bytes,
            &signal_bytes,
        ],
    );

    let mut s0 = u64::from_le_bytes(init.0[0..8].try_into().unwrap());
    let mut s1 = u64::from_le_bytes(init.0[8..16].try_into().unwrap()) | 1;
    let mut s2 = u64::from_le_bytes(init.0[16..24].try_into().unwrap());
    let mut s3 = u64::from_le_bytes(init.0[24..32].try_into().unwrap()) | 1;

    // Fill memory-hard scratchpad with non-linear ARX + multiply expansion.
    for slot in pad.iter_mut() {
        s0 = s0.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(s1);
        s1 = s1.rotate_left(17) ^ s2;
        s2 = s2.wrapping_add(s3).rotate_left(31);
        s3 = s3.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ s0;
        *slot = s0 ^ s2;
    }

    // Data-dependent CPU execution rounds (models RandomX-class cache + ALU dependency chains).
    let mut acc_a = s0 ^ nonce;
    let mut acc_b = s1.wrapping_add(nonce);
    for r in 0..rounds {
        let idx_a = (acc_a as usize) & mask;
        let mem_a = pad[idx_a];
        // Branch/mux pattern favoring superscalar CPU branch predictors over fixed ASIC pipelines.
        let branch_adj = if (mem_a & 0b101) == 0b101 {
            acc_b.rotate_left(13).wrapping_mul(0x94d0_49bb_1331_11eb)
        } else {
            acc_b.wrapping_add(mem_a ^ (r as u64))
        };
        acc_a = acc_a.wrapping_mul(mem_a | 1).rotate_left(23) ^ branch_adj;
        let idx_b = (acc_a.rotate_right(11) as usize) & mask;
        let mem_b = pad[idx_b];
        acc_b = acc_b.wrapping_add(mem_b) ^ acc_a;
        pad[idx_b] = mem_b.wrapping_add(acc_a);
        pad[idx_a] = mem_a ^ acc_b;
    }

    let fold_a = pad[(acc_a as usize) & mask];
    let fold_b = pad[(acc_b as usize) & mask];
    domain_hash(
        "XCR.PONC.FINAL.V2",
        &[
            epoch_seed.as_bytes(),
            worker.as_bytes(),
            &nonce_bytes,
            &signal_bytes,
            &acc_a.to_le_bytes(),
            &acc_b.to_le_bytes(),
            &fold_a.to_le_bytes(),
            &fold_b.to_le_bytes(),
        ],
    )
}

/// Executes the memory-hard randomized CPU virtual machine over a reusable thread-local L2/L3 scratchpad
/// so zero `2 MiB` heap allocations occur per hash.
pub fn execute_ponc_vm(
    epoch_seed: &Hash32,
    worker: &Address,
    nonce: u64,
    signal_bits: u32,
    cfg: &PoncVmConfig,
) -> Hash32 {
    let words = cfg.scratchpad_words.max(64).next_power_of_two();
    PONC_PAD.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < words {
            buf.resize(words, 0);
        }
        execute_ponc_vm_core(
            epoch_seed,
            worker,
            nonce,
            signal_bits,
            cfg.rounds,
            &mut buf[..words],
        )
    })
}
