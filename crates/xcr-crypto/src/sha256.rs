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

//! RFC 6234 SHA-256 and the domain-separated, length-prefixed hash built on it.

use crate::ct::zeroize_bytes;
use xcr_types::{ChainDomain, Hash32};

pub(crate) const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[doc(hidden)]
pub const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming RFC 6234 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    pub(crate) state: [u32; 8],
    pub(crate) buf: [u8; 64],
    pub(crate) buf_len: usize,
    pub(crate) total_bytes: u64,
}

impl Default for Sha256 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                compress_state(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let (blocks, rem) = data.as_chunks::<64>();
        for block in blocks {
            compress_state(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            compress_state(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_state(&mut self.state, &self.buf);

        state_to_bytes(&self.state)
    }

    #[inline]
    #[allow(dead_code)]
    fn compress_block(&mut self, block: &[u8; 64]) {
        compress_state(&mut self.state, block);
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        self.state.fill(0);
        core::hint::black_box(&mut self.state);
        zeroize_bytes(&mut self.buf);
        self.buf_len = 0;
        self.total_bytes = 0;
    }
}

#[doc(hidden)]
#[inline]
pub fn sha256_compress_words(state: &mut [u32; 8], w: &mut [u32; 16]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    macro_rules! rnd {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $wi:expr) => {{
            let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let ch = $g ^ ($e & ($f ^ $g));
            let temp1 = $h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add($k)
                .wrapping_add($wi);
            let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let maj = ($a & $b) ^ ($c & ($a ^ $b));
            let temp2 = s0.wrapping_add(maj);
            $d = $d.wrapping_add(temp1);
            $h = temp1.wrapping_add(temp2);
        }};
    }

    macro_rules! sched {
        ($i:expr) => {{
            let w15 = w[($i + 1) & 15];
            let w2 = w[($i + 14) & 15];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            let wi = w[$i & 15]
                .wrapping_add(s0)
                .wrapping_add(w[($i + 9) & 15])
                .wrapping_add(s1);
            w[$i & 15] = wi;
            wi
        }};
    }

    macro_rules! rounds8_init {
        ($base:expr) => {{
            rnd!(a, b, c, d, e, f, g, h, SHA256_K[$base], w[$base]);
            rnd!(h, a, b, c, d, e, f, g, SHA256_K[$base + 1], w[$base + 1]);
            rnd!(g, h, a, b, c, d, e, f, SHA256_K[$base + 2], w[$base + 2]);
            rnd!(f, g, h, a, b, c, d, e, SHA256_K[$base + 3], w[$base + 3]);
            rnd!(e, f, g, h, a, b, c, d, SHA256_K[$base + 4], w[$base + 4]);
            rnd!(d, e, f, g, h, a, b, c, SHA256_K[$base + 5], w[$base + 5]);
            rnd!(c, d, e, f, g, h, a, b, SHA256_K[$base + 6], w[$base + 6]);
            rnd!(b, c, d, e, f, g, h, a, SHA256_K[$base + 7], w[$base + 7]);
        }};
    }

    macro_rules! rounds8_sched {
        ($base:expr) => {{
            let w0 = sched!($base);
            rnd!(a, b, c, d, e, f, g, h, SHA256_K[$base], w0);
            let w1 = sched!($base + 1);
            rnd!(h, a, b, c, d, e, f, g, SHA256_K[$base + 1], w1);
            let w2 = sched!($base + 2);
            rnd!(g, h, a, b, c, d, e, f, SHA256_K[$base + 2], w2);
            let w3 = sched!($base + 3);
            rnd!(f, g, h, a, b, c, d, e, SHA256_K[$base + 3], w3);
            let w4 = sched!($base + 4);
            rnd!(e, f, g, h, a, b, c, d, SHA256_K[$base + 4], w4);
            let w5 = sched!($base + 5);
            rnd!(d, e, f, g, h, a, b, c, SHA256_K[$base + 5], w5);
            let w6 = sched!($base + 6);
            rnd!(c, d, e, f, g, h, a, b, SHA256_K[$base + 6], w6);
            let w7 = sched!($base + 7);
            rnd!(b, c, d, e, f, g, h, a, SHA256_K[$base + 7], w7);
        }};
    }

    rounds8_init!(0);
    rounds8_init!(8);
    rounds8_sched!(16);
    rounds8_sched!(24);
    rounds8_sched!(32);
    rounds8_sched!(40);
    rounds8_sched!(48);
    rounds8_sched!(56);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[inline]
pub(crate) fn compress_state(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (dst, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
        *dst = u32::from_be_bytes(*chunk);
    }
    sha256_compress_words(state, &mut w);
}

#[inline]
pub(crate) fn state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
        *dst = word.to_be_bytes();
    }
    out
}

/// Computes RFC 6234 SHA-256 over `data`.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    if data.len() <= 55 {
        let mut block = [0u8; 64];
        block[..data.len()].copy_from_slice(data);
        block[data.len()] = 0x80;
        block[56..64].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
        let mut state = SHA256_IV;
        compress_state(&mut state, &block);
        return state_to_bytes(&state);
    }
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Domain-separated length-prefixed SHA-256 helper preventing cross-protocol hash collisions.
#[inline]
pub fn domain_hash(domain: &str, parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&(parts.len() as u32).to_le_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    Hash32(hasher.finalize())
}

/// [`domain_hash`] for a digest someone signs: `domain_hash(domain, [chain_id, genesis_hash,
/// parts...])`. Every signature a node or wallet checks covers one of these, so no signature
/// carries over to another network or to another run of the same network.
pub fn chain_domain_hash(domain: &str, chain: &ChainDomain, parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(&(domain.len() as u32).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&((parts.len() + 2) as u32).to_le_bytes());
    for part in [chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()]
        .into_iter()
        .chain(parts.iter().copied())
    {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    Hash32(hasher.finalize())
}
