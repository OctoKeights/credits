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

//! ChaCha20-Poly1305 authenticated encryption (RFC 8439), in safe Rust.
//!
//! Used by the P2P session cipher. With 256-bit keys it keeps 128-bit security against a
//! quantum attacker (Grover's algorithm halves symmetric key strength), and it runs about
//! ten times faster than the SHA-256 keystream it replaced
//! (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.1). Checked against the RFC 8439 test vectors.

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// The ChaCha20 block function (RFC 8439 §2.3): 64 bytes of keystream.
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        init[4 + i] = le32(&key[i * 4..]);
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = le32(&nonce[i * 4..]);
    }
    let mut s = init;
    for _ in 0..10 {
        quarter_round(&mut s, 0, 4, 8, 12);
        quarter_round(&mut s, 1, 5, 9, 13);
        quarter_round(&mut s, 2, 6, 10, 14);
        quarter_round(&mut s, 3, 7, 11, 15);
        quarter_round(&mut s, 0, 5, 10, 15);
        quarter_round(&mut s, 1, 6, 11, 12);
        quarter_round(&mut s, 2, 7, 8, 13);
        quarter_round(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// XORs `data` in place with the ChaCha20 keystream starting at block `counter` (§2.4).
fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = chacha20_block(key, counter.wrapping_add(i as u32), nonce);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
    }
}

/// Poly1305 (§2.5) with 26-bit limbs, as in the well-known "donna" implementation.
struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            r: [
                le32(&key[0..]) & 0x03ff_ffff,
                (le32(&key[3..]) >> 2) & 0x03ff_ff03,
                (le32(&key[6..]) >> 4) & 0x03ff_c0ff,
                (le32(&key[9..]) >> 6) & 0x03f0_3fff,
                (le32(&key[12..]) >> 8) & 0x000f_ffff,
            ],
            s: [
                le32(&key[16..]),
                le32(&key[20..]),
                le32(&key[24..]),
                le32(&key[28..]),
            ],
            h: [0; 5],
        }
    }

    /// Absorbs one 16-byte block; `hibit` is `1 << 24` for a full block, 0 for a final
    /// partial block that already carries its terminating 1 byte.
    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r.map(u64::from);
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let h = &mut self.h;
        h[0] += le32(&m[0..]) & 0x03ff_ffff;
        h[1] += (le32(&m[3..]) >> 2) & 0x03ff_ffff;
        h[2] += (le32(&m[6..]) >> 4) & 0x03ff_ffff;
        h[3] += (le32(&m[9..]) >> 6) & 0x03ff_ffff;
        h[4] += (le32(&m[12..]) >> 8) | hibit;
        let [h0, h1, h2, h3, h4] = h.map(u64::from);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        const M: u64 = 0x03ff_ffff;
        d1 += d0 >> 26;
        d2 += d1 >> 26;
        d3 += d2 >> 26;
        d4 += d3 >> 26;
        let mut n0 = (d0 & M) + (d4 >> 26) * 5;
        let n1 = (d1 & M) + (n0 >> 26);
        n0 &= M;
        *h = [
            n0 as u32,
            n1 as u32,
            (d2 & M) as u32,
            (d3 & M) as u32,
            (d4 & M) as u32,
        ];
    }

    fn finish(self) -> [u8; 16] {
        const M: u32 = 0x03ff_ffff;
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= M;
        h2 += c;
        c = h2 >> 26;
        h2 &= M;
        h3 += c;
        c = h3 >> 26;
        h3 &= M;
        h4 += c;
        c = h4 >> 26;
        h4 &= M;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= M;
        h1 += c;

        // g = h + 5 - 2^130; use it if h >= p (constant time).
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= M;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= M;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= M;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= M;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);
        let use_g = (g4 >> 31).wrapping_sub(1);
        let keep_h = !use_g;
        h0 = (h0 & keep_h) | (g0 & use_g);
        h1 = (h1 & keep_h) | (g1 & use_g);
        h2 = (h2 & keep_h) | (g2 & use_g);
        h3 = (h3 & keep_h) | (g3 & use_g);
        h4 = (h4 & keep_h) | (g4 & use_g);

        let w = [
            h0 | (h1 << 26),
            (h1 >> 6) | (h2 << 20),
            (h2 >> 12) | (h3 << 14),
            (h3 >> 18) | (h4 << 8),
        ];
        let mut out = [0u8; 16];
        let mut carry = 0u64;
        for i in 0..4 {
            let f = u64::from(w[i]) + u64::from(self.s[i]) + carry;
            out[i * 4..i * 4 + 4].copy_from_slice(&(f as u32).to_le_bytes());
            carry = f >> 32;
        }
        out
    }

    /// Absorbs `data` as zero-padded 16-byte blocks (the AEAD's padding, §2.8).
    fn padded(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            self.block(&b, 1 << 24);
        }
    }
}

/// Poly1305 over a message (§2.5), with the standard rule for a final partial block.
#[cfg(test)]
fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    for chunk in msg.chunks(16) {
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        if chunk.len() == 16 {
            p.block(&b, 1 << 24);
        } else {
            b[chunk.len()] = 1;
            p.block(&b, 0);
        }
    }
    p.finish()
}

fn aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let mut p = Poly1305::new(&otk);
    p.padded(aad);
    p.padded(ciphertext);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    p.block(&lens, 1 << 24);
    p.finish()
}

/// Encrypts `plaintext` in place and returns the 16-byte tag (AEAD_CHACHA20_POLY1305, §2.8).
pub fn seal_in_place(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, data);
    aead_tag(key, nonce, aad, data)
}

/// Checks `tag` and, only if it matches, decrypts `data` in place. Returns `false` (and
/// leaves `data` unchanged) if the tag is wrong.
pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let expected = aead_tag(key, nonce, aad, data);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return false;
    }
    chacha20_xor(key, 1, nonce, data);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).try_into().unwrap()
    }
    const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    #[test]
    fn rfc8439_2_3_2_block_function() {
        let key = arr::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = arr::<12>("000000090000004a00000000");
        assert_eq!(
            chacha20_block(&key, 1, &nonce).to_vec(),
            hex(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
            )
        );
    }

    #[test]
    fn rfc8439_2_4_2_cipher() {
        let key = arr::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = arr::<12>("000000000000004a00000000");
        let mut data = SUNSCREEN.to_vec();
        assert_eq!(data.len(), 114);
        chacha20_xor(&key, 1, &nonce, &mut data);
        assert_eq!(
            data,
            hex(
                "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
            )
        );
    }

    #[test]
    fn long_keystreams_match_the_block_function() {
        let key = [0x42u8; 32];
        let nonce = [7u8; 12];
        for len in [0usize, 63, 64, 255, 256, 257, 1_000, 4_096] {
            let mut fast = vec![0u8; len];
            chacha20_xor(&key, 5, &nonce, &mut fast);
            let mut slow = Vec::with_capacity(len);
            let mut ctr = 5u32;
            while slow.len() < len {
                slow.extend_from_slice(&chacha20_block(&key, ctr, &nonce));
                ctr += 1;
            }
            slow.truncate(len);
            assert_eq!(fast, slow, "len {len}");
        }
    }

    #[test]
    fn rfc8439_2_5_2_poly1305() {
        let key = arr::<32>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        assert_eq!(
            poly1305(&key, b"Cryptographic Forum Research Group").to_vec(),
            hex("a8061dc1305136c6c22b8baf0c0127a9")
        );
    }

    #[test]
    fn rfc8439_2_6_2_poly1305_key_generation() {
        let key = arr::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = arr::<12>("000000000001020304050607");
        assert_eq!(
            chacha20_block(&key, 0, &nonce)[..32].to_vec(),
            hex("8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646")
        );
    }

    #[test]
    fn rfc8439_2_8_2_aead() {
        let key = arr::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = arr::<12>("070000004041424344454647");
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let mut data = SUNSCREEN.to_vec();
        let tag = seal_in_place(&key, &nonce, &aad, &mut data);
        assert_eq!(
            data,
            hex(
                "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
            )
        );
        assert_eq!(tag.to_vec(), hex("1ae10b594f09e26a7e902ecbd0600691"));
        assert!(open_in_place(&key, &nonce, &aad, &mut data, &tag));
        assert_eq!(data, SUNSCREEN);
    }

    #[test]
    fn tampering_is_rejected_and_leaves_data_alone() {
        let key = [9u8; 32];
        let nonce = [4u8; 12];
        let mut data = b"credits over the mesh".to_vec();
        let tag = seal_in_place(&key, &nonce, b"aad", &mut data);
        let sealed = data.clone();
        for i in 0..data.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x80;
            assert!(!open_in_place(&key, &nonce, b"aad", &mut bad, &tag));
        }
        let mut wrong_aad = sealed.clone();
        assert!(!open_in_place(&key, &nonce, b"aaD", &mut wrong_aad, &tag));
        assert_eq!(wrong_aad, sealed);
        let mut bad_tag = tag;
        bad_tag[15] ^= 1;
        assert!(!open_in_place(&key, &nonce, b"aad", &mut data, &bad_tag));
    }

    /// Poly1305 edge case: an accumulator just at or above 2^130 - 5 must reduce correctly
    /// (RFC 8439 appendix A.3 style), checked against a straightforward big-integer model.
    #[test]
    fn poly1305_matches_reference_model_on_random_inputs() {
        // Reference: h = sum (m_i + 2^(8*len)) * r^... computed with u128 pairs mod 2^130-5.
        fn reference(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
            // Numbers as [u64; 3] little-endian limbs (up to 192 bits), mod p = 2^130 - 5.
            type N = [u64; 3];
            fn add(a: N, b: N) -> N {
                let (s0, c0) = a[0].overflowing_add(b[0]);
                let (s1a, c1a) = a[1].overflowing_add(b[1]);
                let (s1, c1b) = s1a.overflowing_add(u64::from(c0));
                let s2 = a[2] + b[2] + u64::from(c1a) + u64::from(c1b);
                [s0, s1, s2]
            }
            fn reduce(mut a: N) -> N {
                // Fold bits above 130: x = lo + hi*2^130 ≡ lo + 5*hi.
                for _ in 0..3 {
                    let hi = a[2] >> 2;
                    a[2] &= 3;
                    a = add(a, [hi * 5, 0, 0]);
                }
                // Final subtraction of p if a >= p.
                let ge = a[2] == 3 && a[1] == u64::MAX && a[0] >= u64::MAX - 4;
                if ge {
                    a = [a[0].wrapping_add(5), 0, 0];
                }
                a
            }
            fn mul(a: N, b: N) -> N {
                // Schoolbook in 32-bit pieces, then reduce.
                let to32 = |x: N| -> [u64; 6] {
                    [
                        x[0] & 0xffff_ffff,
                        x[0] >> 32,
                        x[1] & 0xffff_ffff,
                        x[1] >> 32,
                        x[2] & 0xffff_ffff,
                        x[2] >> 32,
                    ]
                };
                let (a32, b32) = (to32(a), to32(b));
                let mut prod = [0u128; 12];
                for i in 0..6 {
                    for j in 0..6 {
                        prod[i + j] += u128::from(a32[i]) * u128::from(b32[j]);
                    }
                }
                let mut limbs = [0u64; 12];
                let mut carry = 0u128;
                for k in 0..12 {
                    let v = prod[k] + carry;
                    limbs[k] = (v & 0xffff_ffff) as u64;
                    carry = v >> 32;
                }
                // Value = sum limbs[k] * 2^(32k); reduce by splitting at bit 130 repeatedly.
                let mut acc: N = [0, 0, 0];
                // Evaluate from the top: acc = acc * 2^32 + limb, reducing each step.
                for k in (0..12).rev() {
                    let shifted = [
                        acc[0] << 32,
                        (acc[1] << 32) | (acc[0] >> 32),
                        (acc[2] << 32) | (acc[1] >> 32),
                    ];
                    let top = acc[2] >> 32; // bits shifted past 192
                    let mut v = add(shifted, [limbs[k], 0, 0]);
                    // top * 2^192 = top * 2^62 * 2^130 ≡ top * 5 * 2^62
                    v = add(v, [(top * 5) << 62, (top * 5) >> 2, 0]);
                    acc = reduce(v);
                }
                acc
            }
            let le = |b: &[u8]| -> N {
                let mut x = [0u64; 3];
                for (i, &byte) in b.iter().enumerate() {
                    x[i / 8] |= u64::from(byte) << (8 * (i % 8));
                }
                x
            };
            let mut rb = [0u8; 16];
            rb.copy_from_slice(&key[..16]);
            for i in [3, 7, 11, 15] {
                rb[i] &= 15;
            }
            for i in [4, 8, 12] {
                rb[i] &= 252;
            }
            let r = le(&rb);
            let mut h: N = [0, 0, 0];
            for chunk in msg.chunks(16) {
                let mut b = chunk.to_vec();
                b.push(1);
                h = reduce(mul(reduce(add(h, le(&b))), r));
            }
            let s = le(&key[16..]);
            let t = add(h, s);
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&t[0].to_le_bytes());
            out[8..].copy_from_slice(&t[1].to_le_bytes());
            out
        }

        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 200] {
            for _ in 0..20 {
                let mut key = [0u8; 32];
                key.iter_mut().for_each(|b| *b = next() as u8);
                let msg: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                assert_eq!(poly1305(&key, &msg), reference(&key, &msg), "len {len}");
            }
            // All-0xff inputs push the accumulator towards p.
            assert_eq!(
                poly1305(&[0xff; 32], &vec![0xff; len]),
                reference(&[0xff; 32], &vec![0xff; len]),
                "all-ff len {len}"
            );
        }
    }
}
