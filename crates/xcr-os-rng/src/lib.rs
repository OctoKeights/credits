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

//! Zero-dependency **operating-system CSPRNG bridge** (`xcr-os-rng`).
//!
//! Every secret in Credits (wallet seeds, node identities, Shamir entropy, HTLC
//! preimages, ephemeral keys, keystore salts, CSRF tokens) must come from the operating
//! system's cryptographically secure random number generator, never from the clock, process ID
//! or file paths, all of which an attacker can guess.
//!
//! - **Windows:** `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` (the one `unsafe`
//!   FFI call in this crate).
//! - **Linux, macOS, BSD and other Unix:** reads `/dev/urandom` with safe `std::fs` I/O.
//!
//! There is deliberately no fallback: if the OS generator fails, callers get an error instead
//! of weak entropy.
//!
//! It also holds the one primitive every crate needs to wipe a secret from memory,
//! [`wipe_bytes`]: a volatile write per byte, which the compiler must perform, then a `SeqCst`
//! compiler fence. A plain `fill(0)` before memory is freed is a dead store the optimiser may
//! delete, and `std::hint::black_box` is only a hint. It lives here because this is the
//! platform crate already allowed `unsafe`, and every crate that holds keys depends on it, so
//! `xcr-crypto` and `xcr-secrets` stay free of `unsafe` code.

use core::sync::atomic::{Ordering, compiler_fence};
use std::io;

/// Overwrites every byte of `buf` with zero using volatile writes, then a `SeqCst` compiler
/// fence, so the wipe cannot be optimised away or moved after the memory is freed or reused.
pub fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` comes from a `&mut [u8]`, so it is non-null, aligned, initialised and
        // exclusively borrowed for the duration of the write.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// [`wipe_bytes`] for a slice of any plain value type (words of a hash state, polynomial
/// coefficients, memory blocks): each element is overwritten with `T::default()` (zero for the
/// integer types) by a volatile write, then a `SeqCst` compiler fence.
pub fn wipe_slice<T: Copy + Default>(buf: &mut [T]) {
    for item in buf.iter_mut() {
        // SAFETY: `item` comes from a `&mut [T]`, so it is non-null, aligned, initialised and
        // exclusively borrowed; `T: Copy` means no destructor is skipped by overwriting it.
        unsafe { core::ptr::write_volatile(item, T::default()) };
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

/// Fills `buf` with bytes from the operating system's CSPRNG.
pub fn fill_bytes(buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    imp::fill(buf)
}

/// Returns 32 bytes from the operating system's CSPRNG.
pub fn random_32() -> io::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    fill_bytes(&mut out)?;
    Ok(out)
}

#[cfg(windows)]
mod imp {
    use std::io;

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    pub(super) fn fill(buf: &mut [u8]) -> io::Result<()> {
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            // SAFETY: `chunk` is a valid, writable, exclusively borrowed buffer of exactly
            // `chunk.len()` bytes (bounded by `u32::MAX` above); a null algorithm handle is
            // required when passing `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(io::Error::other(format!(
                    "BCryptGenRandom failed with NTSTATUS {status:#010x}"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io::{self, Read};
    use std::sync::OnceLock;

    static URANDOM: OnceLock<File> = OnceLock::new();

    pub(super) fn fill(buf: &mut [u8]) -> io::Result<()> {
        if let Some(mut file) = URANDOM.get() {
            return file.read_exact(buf);
        }
        let opened = File::open("/dev/urandom")?;
        let mut cached: &File = URANDOM.get_or_init(|| opened);
        cached.read_exact(buf)
    }
}

#[cfg(not(any(windows, unix)))]
compile_error!("xcr-os-rng: no operating-system CSPRNG is wired up for this target");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_distinct_non_zero_outputs() {
        let a = random_32().expect("os rng");
        let b = random_32().expect("os rng");
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn fills_large_and_empty_buffers() {
        let mut empty: [u8; 0] = [];
        fill_bytes(&mut empty).expect("empty fill");
        let mut big = vec![0u8; 1 << 16];
        fill_bytes(&mut big).expect("large fill");
        // A 64 KiB all-zero output from a working CSPRNG has probability ~2^-524288.
        assert!(big.iter().any(|&b| b != 0));
    }

    #[test]
    fn concurrent_high_frequency_fills_succeed_without_fd_exhaustion() {
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..256 {
                        let r = random_32().expect("concurrent os rng");
                        assert_ne!(r, [0u8; 32]);
                    }
                });
            }
        });
    }
}

#[cfg(test)]
mod wipe_tests {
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

        let mut words = [u64::MAX; 25];
        wipe_slice(&mut words);
        assert_eq!(words, [0; 25]);
        let mut coeffs = [-7i32; 256];
        wipe_slice(&mut coeffs);
        assert!(coeffs.iter().all(|&c| c == 0));
    }
}

mod release_probe;

pub use release_probe::release_probe;
