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

//! The build hash of a release file: its SHA-256 as it was built, before any Authenticode
//! signature was added (`docs/REPRODUCIBLE_BUILDS.md`).
//!
//! Independent builders rebuild a release in the locked environment of `contrib/repro/` and sign
//! the SHA-256 of every file they get. Windows executables are then signed with the project's
//! Authenticode certificate, which changes their bytes: the signature is appended at an 8-byte
//! boundary, a header entry points at it, and the PE checksum is rewritten. A signature can't be
//! reproduced, so reproducibility is defined on the file before signing, and [`unsigned_form`]
//! takes a signed file back to that form. `contrib/repro/build-inside.sh` leaves every built
//! `.exe` with a zero checksum and a length that is a multiple of 8, so the unsigned build and
//! the same build signed and then stripped are byte-for-byte equal.
//!
//! `contrib/repro/strip-authenticode.py` does the same in a few lines of standard-library Python,
//! for anyone who wants to check a release without running a program this project built.

use std::borrow::Cow;

use xcr_crypto::sha256;

/// Why a file that looks like a PE executable can't be put in its unsigned form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsignedFormError {
    /// The optional header is neither PE32 nor PE32+, or is cut short.
    BadHeader,
    /// The certificate table is not the last thing in the file, is not 8-byte aligned, or
    /// overlaps the headers: not a signature `signtool` would have added.
    UnexpectedCertificateTable,
}

impl std::fmt::Display for UnsignedFormError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadHeader => "the file's PE header is damaged or of an unknown kind",
            Self::UnexpectedCertificateTable => {
                "the file's certificate table is not at its end, so its signature can't be removed"
            }
        })
    }
}

impl std::error::Error for UnsignedFormError {}

const PE32_MAGIC: u16 = 0x10b;
const PE32_PLUS_MAGIC: u16 = 0x20b;
/// Index of the certificate table among the optional header's data directories.
const SECURITY_DIRECTORY: usize = 4;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// `bytes` without an Authenticode signature, with the PE checksum cleared and padded to a
/// multiple of 8 bytes. A file that is not a PE executable is returned unchanged, and so is a
/// built `.exe` from `contrib/repro`, which is already in this form.
pub fn unsigned_form(bytes: &[u8]) -> Result<Cow<'_, [u8]>, UnsignedFormError> {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Ok(Cow::Borrowed(bytes));
    }
    let Some(pe) = u32_at(bytes, 60).map(|v| v as usize) else {
        return Ok(Cow::Borrowed(bytes));
    };
    if bytes.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0".as_slice()) {
        return Ok(Cow::Borrowed(bytes));
    }
    let opt = pe + 24;
    let dirs = match u16_at(bytes, opt).ok_or(UnsignedFormError::BadHeader)? {
        PE32_MAGIC => opt + 96,
        PE32_PLUS_MAGIC => opt + 112,
        _ => return Err(UnsignedFormError::BadHeader),
    };
    if bytes.len() < dirs {
        return Err(UnsignedFormError::BadHeader);
    }
    let count = u32_at(bytes, dirs - 4).ok_or(UnsignedFormError::BadHeader)? as usize;
    let checksum = opt + 64;
    let mut out = bytes.to_vec();
    out[checksum..checksum + 4].fill(0);
    if count > SECURITY_DIRECTORY {
        let entry = dirs + SECURITY_DIRECTORY * 8;
        let offset = u32_at(bytes, entry).ok_or(UnsignedFormError::BadHeader)? as usize;
        let size = u32_at(bytes, entry + 4).ok_or(UnsignedFormError::BadHeader)? as usize;
        if size != 0 {
            if !offset.is_multiple_of(8)
                || offset.checked_add(size) != Some(bytes.len())
                || offset < entry + 8
            {
                return Err(UnsignedFormError::UnexpectedCertificateTable);
            }
            out.truncate(offset);
        }
        out[entry..entry + 8].fill(0);
    }
    out.resize(out.len().next_multiple_of(8), 0);
    Ok(Cow::Owned(out))
}

/// The SHA-256 of `bytes` in [`unsigned_form`]: what a release's `SHA256SUMS` lists for it.
pub fn build_sha256(bytes: &[u8]) -> Result<[u8; 32], UnsignedFormError> {
    Ok(sha256(&unsigned_form(bytes)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal PE32+ image as `contrib/repro` leaves it: 0x400 bytes of headers and section,
    /// zero checksum, no certificate table.
    fn built_exe() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        b[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        for (i, byte) in b.iter_mut().enumerate().skip(0x200) {
            *byte = (i % 251) as u8;
        }
        b
    }

    /// What Authenticode signing does to `exe`: a new checksum, the certificate table appended
    /// at an 8-byte boundary, and the header entry pointing at it.
    fn signed(exe: &[u8]) -> Vec<u8> {
        let mut b = exe.to_vec();
        let opt = 0x80 + 24;
        b[opt + 64..opt + 68].copy_from_slice(&0x0012_3456u32.to_le_bytes());
        b.resize(b.len().next_multiple_of(8), 0);
        let offset = b.len() as u32;
        let cert = [0xA5u8; 1500];
        b.extend_from_slice(&cert);
        let entry = opt + 112 + SECURITY_DIRECTORY * 8;
        b[entry..entry + 4].copy_from_slice(&offset.to_le_bytes());
        b[entry + 4..entry + 8].copy_from_slice(&(cert.len() as u32).to_le_bytes());
        b
    }

    #[test]
    fn a_built_exe_is_already_in_unsigned_form() {
        let exe = built_exe();
        assert_eq!(unsigned_form(&exe).unwrap().as_ref(), exe.as_slice());
    }

    #[test]
    fn signing_then_stripping_gives_back_the_built_bytes() {
        let exe = built_exe();
        let signed = signed(&exe);
        assert_ne!(signed, exe);
        assert_eq!(unsigned_form(&signed).unwrap().as_ref(), exe.as_slice());
        assert_eq!(build_sha256(&signed).unwrap(), sha256(&exe));
    }

    #[test]
    fn padding_before_the_signature_is_part_of_the_unsigned_form() {
        // A file whose length isn't a multiple of 8: signing pads it first, and so does the
        // unsigned form, so both sides agree.
        let mut exe = built_exe();
        exe.extend_from_slice(&[1, 2, 3]);
        let stripped = unsigned_form(&signed(&exe)).unwrap().into_owned();
        assert_eq!(stripped, unsigned_form(&exe).unwrap().into_owned());
        assert_eq!(stripped.len() % 8, 0);
    }

    #[test]
    fn a_change_outside_the_signature_still_shows() {
        let exe = built_exe();
        let mut tampered = signed(&exe);
        tampered[0x300] ^= 1;
        assert_ne!(build_sha256(&tampered).unwrap(), sha256(&exe));
    }

    #[test]
    fn data_after_the_certificate_table_is_refused() {
        let mut b = signed(&built_exe());
        b.extend_from_slice(b"appended");
        assert_eq!(
            unsigned_form(&b),
            Err(UnsignedFormError::UnexpectedCertificateTable)
        );
    }

    #[test]
    fn other_files_are_hashed_as_they_are() {
        for data in [
            &b""[..],
            b"#!/bin/sh\n",
            b"\x7fELF\x02\x01\x01",
            b"MZ but too short",
        ] {
            assert_eq!(build_sha256(data).unwrap(), sha256(data));
        }
    }

    #[test]
    fn a_damaged_header_is_refused_not_guessed() {
        let mut b = built_exe();
        b[0x80 + 24] = 0x77;
        assert_eq!(unsigned_form(&b), Err(UnsignedFormError::BadHeader));
    }
}
