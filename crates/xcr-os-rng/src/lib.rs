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

use std::io;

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
