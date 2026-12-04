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

//! Wiping secrets from memory.
//!
//! A plain `fill(0)` just before memory is freed is a "dead store": nothing reads it again, so
//! the optimiser may delete it, and `std::hint::black_box` is documented as a best-effort hint,
//! not a guarantee. This module overwrites each byte with `core::ptr::write_volatile`, which the
//! compiler must perform exactly as written, and then issues a `SeqCst` compiler fence so that
//! nothing that follows (the free, or reuse of the memory) is moved ahead of the writes.
//!
//! It is the second and last module of `xcr-secrets` allowed to use `unsafe` (the other is
//! `owner_only::windows_acl`); the one `unsafe` block is a volatile write through a `&mut u8`,
//! which is always valid.

use core::sync::atomic::{Ordering, compiler_fence};

/// Overwrites every byte of `buf` with zero using volatile writes, then a `SeqCst` compiler
/// fence.
pub fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` comes from a `&mut [u8]`, so it is non-null, aligned, initialised and
        // exclusively borrowed for the duration of the write.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Wipes the whole allocation of `bytes`, including any spare capacity beyond its length
/// (where earlier, longer contents may remain), then empties it. The allocation is kept.
pub fn wipe_vec(bytes: &mut Vec<u8>) {
    // Filling up to the capacity never reallocates.
    bytes.resize(bytes.capacity(), 0);
    wipe_bytes(bytes);
    bytes.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipes_every_byte_and_the_spare_capacity() {
        let mut a = [0xa5u8; 37];
        wipe_bytes(&mut a);
        assert_eq!(a, [0; 37]);

        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&[0x5a; 64]);
        v.truncate(10);
        let (ptr, cap) = (v.as_ptr(), v.capacity());
        wipe_vec(&mut v);
        assert!(v.is_empty());
        assert_eq!((v.as_ptr(), v.capacity()), (ptr, cap), "same allocation");
        let spare = v.spare_capacity_mut();
        // SAFETY: `wipe_vec` initialised the whole capacity before clearing the length.
        assert!(spare.iter().all(|b| unsafe { b.assume_init() } == 0));
    }
}
