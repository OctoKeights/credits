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

//! WOTS+ one-time signature chains (w = 16) used under the account Merkle tree.

use crate::account_keys::WOTS_CHAINS;
use crate::sha256::{
    SHA256_IV, compress_state, domain_hash, sha256_compress_words, state_to_bytes,
};
use xcr_types::Hash32;

// `V2` tags: the height-10 tree derives fresh one-time secrets, so no one-time key from the
// earlier 16-leaf (`V1`) trees, some of which were reused, is ever used again for the same seed.
pub(crate) const WOTS_SK_TAG: &str = "XCR.WOTS.SK.V2";
pub(crate) const WOTS_LEAF_TAG: &str = "XCR.WOTS.LEAF.V2";
pub(crate) const WOTS_NODE_TAG: &str = "XCR.WOTS.NODE.V2";

pub(crate) fn wots_secret_seed(master_seed: &[u8; 32], leaf_idx: u32, chain_idx: u8) -> [u8; 32] {
    domain_hash(
        WOTS_SK_TAG,
        &[master_seed, &leaf_idx.to_le_bytes(), &[chain_idx]],
    )
    .0
}

pub(crate) fn wots_chain_advance(
    start: &[u8; 32],
    start_step: u8,
    steps: u8,
    leaf_idx: u32,
    chain_idx: u8,
) -> [u8; 32] {
    if steps == 0 {
        return *start;
    }
    // Exact byte-for-byte pre-built 2-block template for:
    // `domain_hash("XCR.WOTS.STEP.V1", &[&cur, &leaf_idx.to_le_bytes(), &[chain_idx, step]])`
    // Block 0 (bytes 0..64): [16u32 LE][b"XCR.WOTS.STEP.V1"][3u32 LE][32u64 LE][cur: 32B]
    // Block 1 (bytes 64..86 + padding): [4u64 LE][leaf_idx LE][2u64 LE][chain_idx, step][0x80][0..][688u64 BE]
    let mut block0 = [0u8; 64];
    block0[0..4].copy_from_slice(&16u32.to_le_bytes());
    block0[4..20].copy_from_slice(b"XCR.WOTS.STEP.V1");
    block0[20..24].copy_from_slice(&3u32.to_le_bytes());
    block0[24..32].copy_from_slice(&32u64.to_le_bytes());

    let mut block1 = [0u8; 64];
    block1[0..8].copy_from_slice(&4u64.to_le_bytes());
    block1[8..12].copy_from_slice(&leaf_idx.to_le_bytes());
    block1[12..20].copy_from_slice(&2u64.to_le_bytes());
    block1[20] = chain_idx;
    block1[22] = 0x80;
    block1[56..64].copy_from_slice(&(86u64 * 8).to_be_bytes());

    let mut w1_template = [0u32; 16];
    for (dst, chunk) in w1_template.iter_mut().zip(block1.as_chunks::<4>().0.iter()) {
        *dst = u32::from_be_bytes(*chunk);
    }

    let mut cur = *start;
    for step in start_step..(start_step + steps) {
        block0[32..64].copy_from_slice(&cur);
        let mut state = SHA256_IV;
        compress_state(&mut state, &block0);
        let mut w1 = w1_template;
        w1[5] = u32::from_be_bytes([chain_idx, step, 0x80, 0x00]);
        sha256_compress_words(&mut state, &mut w1);
        cur = state_to_bytes(&state);
    }
    cur
}

pub(crate) fn wots_message_digits(
    root: &Hash32,
    leaf_idx: u32,
    message: &[u8],
) -> [u8; WOTS_CHAINS] {
    let digest = domain_hash(
        "XCR.WOTS.MSG.V1",
        &[root.as_bytes(), &leaf_idx.to_le_bytes(), message],
    )
    .0;
    let mut digits = [0u8; WOTS_CHAINS];
    let mut checksum: u16 = 0;
    for (i, &byte) in digest.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        checksum += (15 - hi as u16) + (15 - lo as u16);
    }
    digits[64] = ((checksum >> 8) & 0x0f) as u8;
    digits[65] = ((checksum >> 4) & 0x0f) as u8;
    digits[66] = (checksum & 0x0f) as u8;
    digits
}
