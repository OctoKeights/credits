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

//! Hex text for hashes and addresses.

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

const HEX_DECODE_LUT: [u8; 256] = {
    let mut lut = [0xffu8; 256];
    let mut i = 0u8;
    while i < 10 {
        lut[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut i = 0u8;
    while i < 6 {
        lut[(b'a' + i) as usize] = 10 + i;
        lut[(b'A' + i) as usize] = 10 + i;
        i += 1;
    }
    lut
};

/// Appends lowercase hexadecimal representation of `bytes` directly into `out` without formatting overhead.
#[inline]
pub fn hex_encode_into(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

/// Encodes `bytes` as a lowercase hexadecimal `String`.
#[inline]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    hex_encode_into(&mut out, bytes);
    out
}

/// Decodes a fixed-length hexadecimal string (`2 * N` ASCII hex chars) into `[u8; N]`.
pub fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let b = hex.as_bytes();
    if b.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    let mut bad = 0u8;
    for i in 0..N {
        let hi = HEX_DECODE_LUT[b[2 * i] as usize];
        let lo = HEX_DECODE_LUT[b[2 * i + 1] as usize];
        bad |= hi | lo;
        out[i] = (hi << 4) | lo;
    }
    if (bad & 0xf0) != 0 {
        return None;
    }
    Some(out)
}

/// Decodes an even-length hexadecimal string into a `Vec<u8>`.
pub fn decode_hex_vec(hex: &str) -> Option<Vec<u8>> {
    let b = hex.as_bytes();
    if (b.len() & 1) != 0 {
        return None;
    }
    let mut out = vec![0u8; b.len() / 2];
    for (dst, pair) in out.iter_mut().zip(b.as_chunks::<2>().0.iter()) {
        let hi = HEX_DECODE_LUT[pair[0] as usize];
        let lo = HEX_DECODE_LUT[pair[1] as usize];
        if ((hi | lo) & 0xf0) != 0 {
            return None;
        }
        *dst = (hi << 4) | lo;
    }
    Some(out)
}
