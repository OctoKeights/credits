//
// ==================================================================================================
// ==================================================================================================
// ===============================================++++===============================================
// ========================================++**************++========================================
// =================================++****************************++=================================
// ==============================+***********++++++++++++++***********+==============================
// ==============================+*****+++++*++++++++++++++*+++++*****+==============================
// ==============================+****++++*@@%*++++++++++*%@@*++++****+==============================
// ==============================+****+++++*@@%*++++++++*%@@*+++++****+==============================
// ==============================++++++***%@@@@@@@@@@@@@@@@@@@***++++++==============================
// ==============================++++++*******%@@#****#@@%*******++++++==============================
// ==============================++++++*****%@@@@@@@@@@@@@@%*****++++++==============================
// ===============================++++++********%@@##@@%*********+++++===============================
// ================================++++++********%@@@@%*********+++++================================
// =================================++++++********%@@%********++++++=================================
// ==================================++++++++******%%******++++++++==================================
// ====================================+++++++++********+++++++++====================================
// =======================================++++++++++++++++++++=======================================
// ==========================================++++++++++++++==========================================
// ===============================================++++===============================================
// ==================================================================================================
// ==================================================================================================
//
//                                SPDX-License-Identifier: Apache-2.0
//

//! bgta pjqh rtmi gigd fvnw odpr ovlo frwo rsza ixow rlxl tjyw amfc zyx
//! Pure safe Rust cryptographic foundation for Credits (`XCR`):
//! - **RFC 6234 SHA-256** & domain-separated key derivation (`domain_hash`)
//! - **FIPS 202 SHA-3 / SHAKE** (`keccak`), verified against the full NIST CAVP vector set
//! - **FIPS 204 ML-DSA** lattice signatures (`ml_dsa`), verified against the NIST ACVP vectors
//! - **Hybrid Schnorr25519 + ML-DSA-65 account signatures** (`hybrid`): both halves required,
//!   hash-of-key-bundle addresses (`docs/QUANTUM_READINESS.md` D2, D4)
//! - **RFC 7748 X25519 ECDH** unlinkable **Stealth Addresses** (`XCR.STEALTH.V1`) with 1-byte view tags
//! - **RFC 8032 Twisted Edwards Curve25519** & prime-order `Scalar` field (`edwards`)
//! - **RFC 8391-style WOTS+ (`w = 16`) hash-based one-time signatures** under height-10 Merkle
//!   trees, with multi-scheme account abstraction (`PocketSchnorr25519`, `Ed25519`,
//!   `WotsPlusMerkle`)

#![forbid(unsafe_code)]

pub mod aead;
pub mod chacha20poly1305;
pub mod edwards;
pub mod hash_sig;
pub mod hybrid;
pub mod keccak;
pub mod ml_dsa;
pub mod ml_kem;
pub mod multisig;

pub use aead::{
    AuthenticatedPeer, HANDSHAKE_VERSION, HandshakeAuth, HandshakeAuthError, HandshakeInit,
    HandshakeResp, InitiatorHandshake, PeerIdentity, ResponderHandshake, SessionCipher,
    handshake_network_id,
};
pub use edwards::{
    EdwardsPoint, PrecomputedPointTable, Scalar, schnorr_sign, schnorr_sign_hedged, schnorr_verify,
};
pub use hash_sig::{
    FORS_SIGNATURE_BYTES, ForsStatelessKeypair, ForsStatelessPublicKey, ForsStatelessSignature,
    KeyRotationCert, RotationAuth,
};
pub use hybrid::{
    HYBRID_KEY_BUNDLE_BYTES, HYBRID_ML_DSA_CONTEXT, HYBRID_SIGNATURE_BYTES,
    HYBRID_SIGNATURE_WITH_KEY_BYTES, HybridKeyBundle, SpendSignatureError, verify_account_spend,
};
pub use keccak::{
    Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, ShakeReader, keccak_f1600,
    sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256,
};
pub use ml_dsa::{
    ML_DSA_44, ML_DSA_65, ML_DSA_87, MlDsaError, MlDsaParams, MlDsaSecretKey,
    PreparedMlDsaPublicKey,
};
pub use ml_kem::{
    ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_KEM_SHARED_SECRET_BYTES, MlKemDecapsulationKey,
    MlKemError, MlKemParams, PreparedMlKemDecapsKey,
};
pub use multisig::{MAX_MULTISIG_MEMBERS, MAX_MULTISIG_SIGNATURE_BYTES, MultisigPolicy};

use xcr_types::{Address, Hash32};

const SHA256_K: [u32; 64] = [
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

/// Fills `buf` from the operating system's CSPRNG (`BCryptGenRandom` / `/dev/urandom`).
///
/// Use this, never the clock, process ID or file paths, for every secret: seeds, nonces,
/// ephemeral keys, HTLC preimages, Shamir entropy, salts and tokens.
///
/// # Panics
/// Panics if the operating system's generator fails. There is deliberately no weaker fallback:
/// aborting is safer than issuing guessable keys.
pub fn os_random_fill(buf: &mut [u8]) {
    if let Err(e) = xcr_os_rng::fill_bytes(buf) {
        panic!("operating-system CSPRNG unavailable, refusing to generate weak secrets: {e}");
    }
}

/// Returns 32 bytes from the operating system's CSPRNG. See [`os_random_fill`].
#[must_use]
pub fn os_random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    os_random_fill(&mut out);
    out
}

/// Returns 16 bytes from the operating system's CSPRNG (e.g. keystore salts). See
/// [`os_random_fill`].
#[must_use]
pub fn os_random_16() -> [u8; 16] {
    let mut out = [0u8; 16];
    os_random_fill(&mut out);
    out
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

// ============================================================================
// 64-Bit Radix-2^51 Field Arithmetic (`GF(2^255 - 19)`) & RFC 7748 X25519
// ============================================================================

/// 5-limb 64-bit radix-`2^51` field element (`x = sum_{i=0..4} o[i] * 2^(51*i) mod 2^255-19`).
pub(crate) type Fe25519 = [u64; 5];

pub(crate) const MASK51: u64 = (1u64 << 51) - 1;

/// `2 * p` in radix-`2^51`, preventing unsigned underflow when subtracting a reduced `Fe25519`.
pub(crate) const TWO_P: Fe25519 = [
    0x000f_ffff_ffff_ffda,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
];

/// `4 * p` in radix-`2^51`, preventing unsigned underflow when subtracting a 2-way lazy sum.
pub(crate) const FOUR_P: Fe25519 = [
    0x001f_ffff_ffff_ffb4,
    0x001f_ffff_ffff_fffc,
    0x001f_ffff_ffff_fffc,
    0x001f_ffff_ffff_fffc,
    0x001f_ffff_ffff_fffc,
];

/// `8 * p` in radix-`2^51`, preventing unsigned underflow during subtraction (`b[i] < 2^54`).
pub(crate) const EIGHT_P: Fe25519 = [
    0x003f_ffff_ffff_ff68,
    0x003f_ffff_ffff_fff8,
    0x003f_ffff_ffff_fff8,
    0x003f_ffff_ffff_fff8,
    0x003f_ffff_ffff_fff8,
];

#[inline]
pub(crate) fn carry25519(o: &mut Fe25519) {
    let c0 = o[0] >> 51;
    o[0] &= MASK51;
    o[1] += c0;
    let c1 = o[1] >> 51;
    o[1] &= MASK51;
    o[2] += c1;
    let c2 = o[2] >> 51;
    o[2] &= MASK51;
    o[3] += c2;
    let c3 = o[3] >> 51;
    o[3] &= MASK51;
    o[4] += c3;
    let c4 = o[4] >> 51;
    o[4] &= MASK51;
    o[0] += c4 * 19;
    let c0b = o[0] >> 51;
    o[0] &= MASK51;
    o[1] += c0b;
}

#[inline]
pub(crate) fn sel25519(p: &mut Fe25519, q: &mut Fe25519, b: u64) {
    let mask = b.wrapping_neg();
    for i in 0..5 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

/// Constant-time byte-slice equality check preventing timing side-channel leaks on tags and points.
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Zeroizes `buf` in place and inserts optimization + `SeqCst` compiler barriers so secret key
/// material cannot be optimized away on drop.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(buf);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn load_u64_le(slice: &[u8]) -> u64 {
    u64::from_le_bytes(slice[..8].try_into().unwrap())
}

pub(crate) fn unpack25519(n: &[u8; 32]) -> Fe25519 {
    [
        load_u64_le(&n[0..8]) & MASK51,
        (load_u64_le(&n[6..14]) >> 3) & MASK51,
        (load_u64_le(&n[12..20]) >> 6) & MASK51,
        (load_u64_le(&n[19..27]) >> 1) & MASK51,
        (load_u64_le(&n[24..32]) >> 12) & MASK51,
    ]
}

pub(crate) fn pack25519(n: &Fe25519) -> [u8; 32] {
    let mut t = *n;
    carry25519(&mut t);
    carry25519(&mut t);

    // Constant-time final reduction modulo `p = 2^255 - 19` (`q == 1` iff `t >= p`):
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;

    t[0] += 19 * q;
    let c0 = t[0] >> 51;
    t[0] &= MASK51;
    t[1] += c0;
    let c1 = t[1] >> 51;
    t[1] &= MASK51;
    t[2] += c1;
    let c2 = t[2] >> 51;
    t[2] &= MASK51;
    t[3] += c2;
    let c3 = t[3] >> 51;
    t[3] &= MASK51;
    t[4] = (t[4] + c3) & MASK51;

    let w0 = t[0] | (t[1] << 51);
    let w1 = (t[1] >> 13) | (t[2] << 38);
    let w2 = (t[2] >> 26) | (t[3] << 25);
    let w3 = (t[3] >> 39) | (t[4] << 12);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

#[inline]
pub(crate) fn fe_add_lazy(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

#[inline]
pub(crate) fn fe_sub_lazy(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    [
        (a[0] + TWO_P[0]) - b[0],
        (a[1] + TWO_P[1]) - b[1],
        (a[2] + TWO_P[2]) - b[2],
        (a[3] + TWO_P[3]) - b[3],
        (a[4] + TWO_P[4]) - b[4],
    ]
}

#[inline]
pub(crate) fn fe_sub_lazy4(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    [
        (a[0] + FOUR_P[0]) - b[0],
        (a[1] + FOUR_P[1]) - b[1],
        (a[2] + FOUR_P[2]) - b[2],
        (a[3] + FOUR_P[3]) - b[3],
        (a[4] + FOUR_P[4]) - b[4],
    ]
}

/// 5x5 Radix-`2^51` schoolbook multiplication using native `u128` accumulators (25 muls vs 256).
#[inline]
pub(crate) fn fe_mul(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;

    let b0 = b[0] as u128;
    let b1 = b[1] as u128;
    let b2 = b[2] as u128;
    let b3 = b[3] as u128;
    let b4 = b[4] as u128;

    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;

    let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mask = MASK51 as u128;
    let c0 = t0 >> 51;
    t0 &= mask;
    t1 += c0;
    let c1 = t1 >> 51;
    t1 &= mask;
    t2 += c1;
    let c2 = t2 >> 51;
    t2 &= mask;
    t3 += c2;
    let c3 = t3 >> 51;
    t3 &= mask;
    t4 += c3;
    let c4 = t4 >> 51;
    t4 &= mask;
    t0 += c4 * 19;
    let c0b = t0 >> 51;
    t0 &= mask;
    t1 += c0b;

    [t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]
}

/// Symmetric 5-limb squaring using only 15 `u128` multiplications (17x fewer than naive 16-limb).
#[inline]
pub(crate) fn fe_sq(a: &Fe25519) -> Fe25519 {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;

    let a0_2 = a0 * 2;
    let a1_2 = a1 * 2;
    let a1_38 = a1 * 38;
    let a2_38 = a2 * 38;
    let a3_19 = a3 * 19;
    let a3_38 = a3 * 38;
    let a4_19 = a4 * 19;

    let mut t0 = a0 * a0 + a1_38 * a4 + a2_38 * a3;
    let mut t1 = a0_2 * a1 + a2_38 * a4 + a3_19 * a3;
    let mut t2 = a0_2 * a2 + a1 * a1 + a3_38 * a4;
    let mut t3 = a0_2 * a3 + a1_2 * a2 + a4_19 * a4;
    let mut t4 = a0_2 * a4 + a1_2 * a3 + a2 * a2;

    let mask = MASK51 as u128;
    let c0 = t0 >> 51;
    t0 &= mask;
    t1 += c0;
    let c1 = t1 >> 51;
    t1 &= mask;
    t2 += c1;
    let c2 = t2 >> 51;
    t2 &= mask;
    t3 += c2;
    let c3 = t3 >> 51;
    t3 &= mask;
    t4 += c3;
    let c4 = t4 >> 51;
    t4 &= mask;
    t0 += c4 * 19;
    let c0b = t0 >> 51;
    t0 &= mask;
    t1 += c0b;

    [t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]
}

#[inline]
fn fe_mul121665(a: &Fe25519) -> Fe25519 {
    const C: u128 = 121_665;
    let mut t0 = (a[0] as u128) * C;
    let mut t1 = (a[1] as u128) * C;
    let mut t2 = (a[2] as u128) * C;
    let mut t3 = (a[3] as u128) * C;
    let mut t4 = (a[4] as u128) * C;

    let mask = MASK51 as u128;
    let c0 = t0 >> 51;
    t0 &= mask;
    t1 += c0;
    let c1 = t1 >> 51;
    t1 &= mask;
    t2 += c1;
    let c2 = t2 >> 51;
    t2 &= mask;
    t3 += c2;
    let c3 = t3 >> 51;
    t3 &= mask;
    t4 += c3;
    let c4 = t4 >> 51;
    t4 &= mask;
    t0 += c4 * 19;
    let c0b = t0 >> 51;
    t0 &= mask;
    t1 += c0b;

    [t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64]
}

#[inline]
pub(crate) fn fe_sq_n(x: &Fe25519, n: usize) -> Fe25519 {
    let mut r = fe_sq(x);
    for _ in 1..n {
        r = fe_sq(&r);
    }
    r
}

/// Shared DJB addition-chain core computing `(z^(2^250 - 1), z^11)` in `249S + 10M`.
#[inline]
pub(crate) fn fe_pow_2_250_minus_1(z: &Fe25519) -> (Fe25519, Fe25519) {
    let z2 = fe_sq(z); // 2
    let t0 = fe_sq_n(&z2, 2); // 8
    let z9 = fe_mul(&t0, z); // 9
    let z11 = fe_mul(&z9, &z2); // 11
    let t0 = fe_sq(&z11); // 22
    let z_5_0 = fe_mul(&t0, &z9); // 2^5 - 1

    let t0 = fe_sq_n(&z_5_0, 5);
    let z_10_0 = fe_mul(&t0, &z_5_0); // 2^10 - 1

    let t0 = fe_sq_n(&z_10_0, 10);
    let z_20_0 = fe_mul(&t0, &z_10_0); // 2^20 - 1

    let t0 = fe_sq_n(&z_20_0, 20);
    let t0 = fe_mul(&t0, &z_20_0); // 2^40 - 1
    let t0 = fe_sq_n(&t0, 10);
    let z_50_0 = fe_mul(&t0, &z_10_0); // 2^50 - 1

    let t0 = fe_sq_n(&z_50_0, 50);
    let z_100_0 = fe_mul(&t0, &z_50_0); // 2^100 - 1

    let t0 = fe_sq_n(&z_100_0, 100);
    let t0 = fe_mul(&t0, &z_100_0); // 2^200 - 1
    let t0 = fe_sq_n(&t0, 50);
    let z_250_0 = fe_mul(&t0, &z_50_0); // 2^250 - 1

    (z_250_0, z11)
}

/// Constant-time field inversion `z^(p - 2) = z^(2^255 - 21) mod p` via DJB addition chain (`254S + 11M`).
#[inline]
pub(crate) fn fe_inv(i: &Fe25519) -> Fe25519 {
    let (z_250_0, z11) = fe_pow_2_250_minus_1(i);
    fe_mul(&fe_sq_n(&z_250_0, 5), &z11)
}

/// Montgomery batch inversion over `GF(2^255 - 19)` (`1` inversion + `3*(n-1)` multiplications).
pub(crate) fn fe_batch_inv(elems: &mut [Fe25519]) {
    let n = elems.len();
    if n == 0 {
        return;
    }
    if n == 1 {
        elems[0] = fe_inv(&elems[0]);
        return;
    }
    if n <= 64 {
        let mut prefix = [[0u64; 5]; 64];
        prefix[0] = elems[0];
        for i in 1..n {
            prefix[i] = fe_mul(&prefix[i - 1], &elems[i]);
        }
        if pack25519(&prefix[n - 1]) == [0u8; 32] {
            for e in elems.iter_mut() {
                *e = fe_inv(e);
            }
            return;
        }
        let mut inv_acc = fe_inv(&prefix[n - 1]);
        for i in (1..n).rev() {
            let orig = elems[i];
            elems[i] = fe_mul(&inv_acc, &prefix[i - 1]);
            inv_acc = fe_mul(&inv_acc, &orig);
        }
        elems[0] = inv_acc;
        return;
    }

    let mut prefix = vec![[0u64; 5]; n];
    prefix[0] = elems[0];
    for i in 1..n {
        prefix[i] = fe_mul(&prefix[i - 1], &elems[i]);
    }
    if pack25519(&prefix[n - 1]) == [0u8; 32] {
        for e in elems.iter_mut() {
            *e = fe_inv(e);
        }
        return;
    }
    let mut inv_acc = fe_inv(&prefix[n - 1]);
    for i in (1..n).rev() {
        let orig = elems[i];
        elems[i] = fe_mul(&inv_acc, &prefix[i - 1]);
        inv_acc = fe_mul(&inv_acc, &orig);
    }
    elems[0] = inv_acc;
}

/// RFC 7748 X25519 scalar multiplication over Curve25519.
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = unpack25519(point);
    let mut a: Fe25519 = [1, 0, 0, 0, 0];
    let mut b = x;
    let mut c: Fe25519 = [0, 0, 0, 0, 0];
    let mut d: Fe25519 = [1, 0, 0, 0, 0];
    let mut prev_bit = 0u64;

    for pos in (0..=254).rev() {
        let bit = ((z[pos >> 3] >> (pos & 7)) & 1) as u64;
        let swap = bit ^ prev_bit;
        prev_bit = bit;
        sel25519(&mut a, &mut b, swap);
        sel25519(&mut c, &mut d, swap);

        let e = fe_add_lazy(&a, &c);
        let a_sub = fe_sub_lazy(&a, &c);
        let c_add = fe_add_lazy(&b, &d);
        let b_sub = fe_sub_lazy(&b, &d);
        let d_sq = fe_sq(&e);
        let f_sq = fe_sq(&a_sub);
        let a_mul = fe_mul(&c_add, &a_sub);
        let c_mul = fe_mul(&b_sub, &e);
        let e_sum = fe_add_lazy(&a_mul, &c_mul);
        let a_diff = fe_sub_lazy(&a_mul, &c_mul);
        let b_sq = fe_sq(&a_diff);
        let c_diff = fe_sub_lazy(&d_sq, &f_sq);
        let a_c121 = fe_mul121665(&c_diff);
        let a_sum = fe_add_lazy(&a_c121, &d_sq);
        c = fe_mul(&c_diff, &a_sum);
        a = fe_mul(&d_sq, &f_sq);
        d = fe_mul(&b_sq, &x);
        b = fe_sq(&e_sum);
    }
    sel25519(&mut a, &mut b, prev_bit);
    sel25519(&mut c, &mut d, prev_bit);

    let inv_c = fe_inv(&c);
    pack25519(&fe_mul(&a, &inv_c))
}

/// Computes `x25519(scalar, 9)` public key on Curve25519 basepoint `u = 9`.
pub fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

// ============================================================================
// Account Abstraction & Asymmetric WOTS+ / Merkle Signatures
// ============================================================================

/// Multi-scheme account abstraction tags built into Credits from Genesis.
///
/// The numeric wire IDs are stable; only the Rust names were corrected (see
/// `docs/QUANTUM_READINESS.md` §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignatureScheme {
    /// `Spending Pocket` key: Schnorr over edwards25519 (Curve25519) with SHA-256 challenges.
    ///
    /// Formerly named `PasskeyP256`. It never used NIST P-256, so it cannot be held in a
    /// FaceID / TouchID secure enclave (those only support P-256). Not quantum-safe.
    PocketSchnorr25519 = 1,
    /// Node & validator identity: Schnorr over edwards25519 with SHA-256 challenges.
    ///
    /// This is *not* RFC 8032 EdDSA and is not interoperable with standard Ed25519 libraries.
    /// Not quantum-safe.
    Ed25519 = 2,
    /// Stateful hash-based signatures: WOTS+ (`w = 16`) one-time keys under a height-10 Merkle
    /// tree, giving [`WOTS_MAX_SIGNATURES`] signatures per key. Quantum-resistant **only while
    /// no one-time key is ever reused**, which is why signing goes through
    /// [`Keypair::sign_one_time`] and a durable [`OneTimeLeafStore`].
    ///
    /// Formerly named `HybridPqMlDsa65`. It never contained ML-DSA.
    WotsPlusMerkle = 3,
    /// Quantum-safe account key (`docs/QUANTUM_READINESS.md` D2 and D4): Schnorr over edwards25519
    /// **and** ML-DSA-65 (FIPS 204). A signature is valid only if **both** halves verify, so
    /// breaking it needs both a classical break of the curve and a break of ML-DSA (or a bug in
    /// our ML-DSA code is backstopped by today's classical security).
    ///
    /// The on-chain [`PublicKey`] holds only the 32-byte commitment
    /// [`HybridKeyBundle::commitment`]; the 1,984-byte [`HybridKeyBundle`] is published once
    /// (embedded in a signature, typically on first spend) and kept in chain state.
    HybridSchnorr25519MlDsa65 = 4,
    /// k-of-n multisig account (`docs/QUANTUM_READINESS.md` item 10, replacing FROST): the key's
    /// `merkle_root` commits to a [`MultisigPolicy`] of hybrid member keys, and a spend carries
    /// at least `k` separate member hybrid signatures ([`Signature::Multisig`]). There is no
    /// single secret key for this scheme.
    HybridMultisig = 5,
}

impl SignatureScheme {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PocketSchnorr25519),
            2 => Some(Self::Ed25519),
            3 => Some(Self::WotsPlusMerkle),
            4 => Some(Self::HybridSchnorr25519MlDsa65),
            5 => Some(Self::HybridMultisig),
            _ => None,
        }
    }

    /// `true` for the account schemes mainnet accepts (D1): a hybrid key, or a multisig of
    /// hybrid keys.
    pub const fn is_quantum_safe_account(self) -> bool {
        matches!(self, Self::HybridSchnorr25519MlDsa65 | Self::HybridMultisig)
    }
}

const WOTS_CHAINS: usize = 67; // 64 message nibbles + 3 checksum nibbles (base-16)
/// Merkle tree height of a [`SignatureScheme::WotsPlusMerkle`] key.
pub const WOTS_MERKLE_HEIGHT: usize = 10;
/// One-time signatures available per [`SignatureScheme::WotsPlusMerkle`] key (`2^10 = 1,024`).
pub const WOTS_MAX_SIGNATURES: u32 = 1 << WOTS_MERKLE_HEIGHT;
/// Encoded size of a WOTS+/Merkle signature: scheme (1) + leaf index (4) + 67 chain values +
/// Merkle authentication path (`2,469` bytes).
pub const WOTS_SIGNATURE_BYTES: usize = 5 + WOTS_CHAINS * 32 + WOTS_MERKLE_HEIGHT * 32;
const MERKLE_HEIGHT: usize = WOTS_MERKLE_HEIGHT;
const MERKLE_LEAVES: usize = WOTS_MAX_SIGNATURES as usize;

/// Durable, monotonic record of which one-time keys a [`SignatureScheme::WotsPlusMerkle`] key
/// has used.
///
/// Signing two different messages with the same WOTS+ one-time key lets anyone forge new
/// signatures with an ordinary computer. Implementations **must**:
/// - never return the same leaf twice for the same `key_root`, across restarts, crashes,
///   and multiple clones of the same [`Keypair`];
/// - make the reservation durable (e.g. `fsync`) **before** returning it;
/// - fail rather than guess when their record is missing or unreadable.
pub trait OneTimeLeafStore {
    /// Durably reserves and returns the next unused leaf index for the key whose Merkle root is
    /// `key_root`. A returned value `>= WOTS_MAX_SIGNATURES` means the key is used up.
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String>;
}

/// Why [`Keypair::sign_one_time`] refused to sign. No signature is ever produced on error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OneTimeSignError {
    /// The keypair uses a stateless scheme; call [`Keypair::sign`] instead.
    NotStateful,
    /// All [`WOTS_MAX_SIGNATURES`] one-time keys have been used. Register a new key.
    Exhausted,
    /// The durable store could not record the reservation.
    StoreFailed(String),
    /// The store handed out a leaf this keypair already used, meaning the store was reset,
    /// rolled back, or swapped. Signing would reuse a one-time key.
    StaleStore {
        reserved: u32,
        already_used_below: u32,
    },
}

impl core::fmt::Display for OneTimeSignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotStateful => f.write_str("key is not a stateful one-time signature key"),
            Self::Exhausted => write!(
                f,
                "all {WOTS_MAX_SIGNATURES} one-time signatures for this key are used; register a new key"
            ),
            Self::StoreFailed(e) => write!(f, "could not durably reserve a one-time key: {e}"),
            Self::StaleStore {
                reserved,
                already_used_below,
            } => write!(
                f,
                "one-time key store returned leaf {reserved}, but leaves below {already_used_below} \
                 were already used by this key; refusing to reuse a one-time key"
            ),
        }
    }
}

impl std::error::Error for OneTimeSignError {}

/// In-memory [`OneTimeLeafStore`] for tests and throwaway keys.
///
/// **Not durable.** Never use it for keys that protect funds: the record is lost on restart.
#[derive(Clone, Debug, Default)]
pub struct EphemeralLeafStore {
    next: Vec<(Hash32, u32)>,
}

impl OneTimeLeafStore for EphemeralLeafStore {
    fn reserve_next_leaf(&mut self, key_root: &Hash32) -> Result<u32, String> {
        let slot = match self.next.iter().position(|(root, _)| root == key_root) {
            Some(i) => i,
            None => {
                self.next.push((*key_root, 0));
                self.next.len() - 1
            }
        };
        let leaf = self.next[slot].1;
        if leaf < WOTS_MAX_SIGNATURES {
            self.next[slot].1 = leaf + 1;
        }
        Ok(leaf)
    }
}

/// Verifiable asymmetric public key bound to an unfreezable Layer-1 `Address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub scheme: SignatureScheme,
    pub merkle_root: Hash32,
}

impl PublicKey {
    pub fn to_address(&self) -> Address {
        let tag = [self.scheme as u8];
        let digest = domain_hash("XCR.ACCOUNT.ADDR.V1", &[&tag, self.merkle_root.as_bytes()]);
        Address(digest.0)
    }

    /// Verifies `signature` against `message` using ONLY public key material (zero secret state).
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        match signature {
            Signature::FastSchnorr { scheme, sig64 } => {
                if *scheme != self.scheme
                    || *scheme == SignatureScheme::WotsPlusMerkle
                    || *scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    || *scheme == SignatureScheme::HybridMultisig
                {
                    return false;
                }
                schnorr_verify(self.merkle_root.as_bytes(), message, sig64)
            }
            Signature::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                // Without an embedded bundle the full key material lives in chain state: use
                // `verify_with_key_bundle` instead.
                let Some(bundle) = key_bundle else {
                    return false;
                };
                self.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && hybrid::verify_hybrid(&self.merkle_root, bundle, message, sig64, ml_dsa_sig)
            }
            Signature::PqWots {
                scheme,
                leaf_index,
                chains,
                auth_path,
            } => {
                if *scheme != self.scheme
                    || *scheme != SignatureScheme::WotsPlusMerkle
                    || (*leaf_index as usize) >= MERKLE_LEAVES
                    || chains.len() != WOTS_CHAINS
                    || auth_path.len() != MERKLE_HEIGHT
                {
                    return false;
                }
                let digits = wots_message_digits(&self.merkle_root, *leaf_index, message);
                let mut pk_parts = [0u8; WOTS_CHAINS * 32];
                for i in 0..WOTS_CHAINS {
                    let remaining = 15u8.saturating_sub(digits[i]);
                    let end_node =
                        wots_chain_advance(&chains[i], digits[i], remaining, *leaf_index, i as u8);
                    pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&end_node);
                }
                let mut current =
                    domain_hash(WOTS_LEAF_TAG, &[&leaf_index.to_le_bytes(), &pk_parts]);
                let mut idx = *leaf_index as usize;
                for sibling in auth_path {
                    current = if idx & 1 == 0 {
                        domain_hash(WOTS_NODE_TAG, &[current.as_bytes(), sibling.as_bytes()])
                    } else {
                        domain_hash(WOTS_NODE_TAG, &[sibling.as_bytes(), current.as_bytes()])
                    };
                    idx >>= 1;
                }
                current == self.merkle_root
            }
            Signature::Multisig { policy, shares } => {
                multisig::verify_multisig(self, message, policy, shares)
            }
        }
    }

    /// Verifies a [`SignatureScheme::HybridSchnorr25519MlDsa65`] signature using a key bundle
    /// held in chain state (published earlier, D4). `bundle` must hash to this key's
    /// commitment. If the signature also embeds a bundle, it must be the same one.
    ///
    /// Non-hybrid keys and signatures fall back to [`PublicKey::verify`].
    pub fn verify_with_key_bundle(
        &self,
        message: &[u8],
        signature: &Signature,
        bundle: &HybridKeyBundle,
    ) -> bool {
        match signature {
            Signature::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                if key_bundle
                    .as_deref()
                    .is_some_and(|embedded| embedded != bundle)
                {
                    return false;
                }
                self.scheme == SignatureScheme::HybridSchnorr25519MlDsa65
                    && hybrid::verify_hybrid(&self.merkle_root, bundle, message, sig64, ml_dsa_sig)
            }
            _ => self.verify(message, signature),
        }
    }
}

/// Multi-tier signature supporting compact **65-byte Curve25519 Schnorr** for sub-1.2KB MTU fast
/// payments/votes (`PocketSchnorr25519`, `Ed25519`) and **2,469-byte hash-based WOTS+/Merkle**
/// ([`WOTS_SIGNATURE_BYTES`]) for `Savings Vault` guardians (`WotsPlusMerkle`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signature {
    FastSchnorr {
        scheme: SignatureScheme,
        sig64: [u8; 64],
    },
    PqWots {
        scheme: SignatureScheme,
        leaf_index: u32,
        chains: Vec<[u8; 32]>,
        auth_path: Vec<Hash32>,
    },
    /// [`SignatureScheme::HybridSchnorr25519MlDsa65`]: Schnorr **and** ML-DSA-65, both
    /// required. `key_bundle` is present when the signature publishes the account's key
    /// material (normally on first spend, [`HYBRID_SIGNATURE_WITH_KEY_BYTES`]); otherwise the
    /// bundle comes from chain state ([`HYBRID_SIGNATURE_BYTES`]).
    Hybrid {
        sig64: [u8; 64],
        ml_dsa_sig: Box<[u8]>,
        key_bundle: Option<Box<HybridKeyBundle>>,
    },
    /// [`SignatureScheme::HybridMultisig`]: the account's policy and at least `threshold`
    /// member hybrid signatures, in strictly increasing member-index order.
    Multisig {
        policy: MultisigPolicy,
        shares: Vec<(u8, Signature)>,
    },
}

impl Signature {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::FastSchnorr { scheme, sig64 } => {
                let mut out = Vec::with_capacity(65);
                out.push(*scheme as u8);
                out.extend_from_slice(sig64);
                out
            }
            Self::PqWots {
                scheme,
                leaf_index,
                chains,
                auth_path,
            } => {
                let mut out = Vec::with_capacity(WOTS_SIGNATURE_BYTES);
                out.push(*scheme as u8);
                out.extend_from_slice(&leaf_index.to_le_bytes());
                for c in chains {
                    out.extend_from_slice(c);
                }
                for node in auth_path {
                    out.extend_from_slice(node.as_bytes());
                }
                out
            }
            Self::Hybrid {
                sig64,
                ml_dsa_sig,
                key_bundle,
            } => {
                // [scheme 4][schnorr 64][ml-dsa 3,309][flag 0|1][bundle 1,984 if flag = 1]
                let mut out = Vec::with_capacity(if key_bundle.is_some() {
                    HYBRID_SIGNATURE_WITH_KEY_BYTES
                } else {
                    HYBRID_SIGNATURE_BYTES
                });
                out.push(SignatureScheme::HybridSchnorr25519MlDsa65 as u8);
                out.extend_from_slice(sig64);
                out.extend_from_slice(ml_dsa_sig);
                match key_bundle {
                    Some(bundle) => {
                        out.push(1);
                        out.extend_from_slice(&bundle.to_bytes());
                    }
                    None => out.push(0),
                }
                out
            }
            Self::Multisig { policy, shares } => {
                let mut out = Vec::new();
                multisig::encode(policy, shares, &mut out);
                out
            }
        }
    }

    /// The embedded hybrid key bundle, if this signature publishes one.
    pub fn hybrid_key_bundle(&self) -> Option<&HybridKeyBundle> {
        match self {
            Self::Hybrid {
                key_bundle: Some(bundle),
                ..
            } => Some(bundle),
            _ => None,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let &first = bytes.first()?;
        let scheme = SignatureScheme::from_u8(first)?;
        if scheme == SignatureScheme::HybridMultisig {
            return multisig::decode(&bytes[1..]);
        }
        if scheme == SignatureScheme::HybridSchnorr25519MlDsa65 {
            const ML_DSA_START: usize = 65;
            const FLAG_AT: usize = ML_DSA_START + hybrid::HYBRID_ML_DSA_SIG_BYTES;
            let key_bundle = match (bytes.len(), bytes.get(FLAG_AT)) {
                (HYBRID_SIGNATURE_BYTES, Some(0)) => None,
                (HYBRID_SIGNATURE_WITH_KEY_BYTES, Some(1)) => Some(Box::new(
                    HybridKeyBundle::from_bytes(&bytes[FLAG_AT + 1..])?,
                )),
                _ => return None,
            };
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&bytes[1..ML_DSA_START]);
            return Some(Self::Hybrid {
                sig64,
                ml_dsa_sig: bytes[ML_DSA_START..FLAG_AT].into(),
                key_bundle,
            });
        }
        if scheme != SignatureScheme::WotsPlusMerkle {
            if bytes.len() != 65 {
                return None;
            }
            let mut sig64 = [0u8; 64];
            sig64.copy_from_slice(&bytes[1..65]);
            return Some(Self::FastSchnorr { scheme, sig64 });
        }
        if bytes.len() != WOTS_SIGNATURE_BYTES {
            return None;
        }
        let leaf_index = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let mut offset = 5;
        let mut chains = Vec::with_capacity(WOTS_CHAINS);
        for _ in 0..WOTS_CHAINS {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[offset..offset + 32]);
            chains.push(arr);
            offset += 32;
        }
        let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);
        for _ in 0..MERKLE_HEIGHT {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes[offset..offset + 32]);
            auth_path.push(Hash32(arr));
            offset += 32;
        }
        Some(Self::PqWots {
            scheme,
            leaf_index,
            chains,
            auth_path,
        })
    }
}

#[derive(Clone)]
enum KeypairInner {
    FastSchnorr {
        secret: Scalar,
    },
    PqWots {
        master_seed: [u8; 32],
        tree_nodes: Vec<Vec<Hash32>>,
        next_leaf: u32,
    },
    Hybrid(Box<hybrid::HybridSecret>),
}

impl Drop for KeypairInner {
    fn drop(&mut self) {
        match self {
            Self::FastSchnorr { secret } => {
                zeroize_bytes(&mut secret.0);
            }
            Self::PqWots {
                master_seed,
                next_leaf,
                ..
            } => {
                zeroize_bytes(master_seed);
                *next_leaf = 0;
            }
            Self::Hybrid(_) => {
                // `HybridSecret` and `MlDsaSecretKey` zeroize themselves on drop.
            }
        }
    }
}

/// Sovereign signing keypair supporting deterministic key generation and signing.
///
/// [`SignatureScheme::WotsPlusMerkle`] keys are **stateful**: sign them only with
/// [`Keypair::sign_one_time`]. The leaf counter kept inside the keypair is only a second line of
/// defense; the durable [`OneTimeLeafStore`] is the source of truth, because a keypair rebuilt
/// from its seed (or cloned) starts with no memory of earlier signatures.
#[derive(Clone)]
pub struct Keypair {
    scheme: SignatureScheme,
    inner: KeypairInner,
    public: PublicKey,
}

impl Keypair {
    /// # Panics
    ///
    /// For [`SignatureScheme::HybridMultisig`], which has no single secret key: build that
    /// account from a [`MultisigPolicy`] of hybrid member keys instead.
    pub fn from_seed(scheme: SignatureScheme, master_seed: [u8; 32]) -> Self {
        match scheme {
            SignatureScheme::HybridMultisig => {
                panic!("a multisig account has no single key; use MultisigPolicy")
            }
            SignatureScheme::HybridSchnorr25519MlDsa65 => {
                let secret = hybrid::HybridSecret::from_seed(&master_seed);
                let merkle_root = secret.commitment();
                Self {
                    scheme,
                    inner: KeypairInner::Hybrid(Box::new(secret)),
                    public: PublicKey {
                        scheme,
                        merkle_root,
                    },
                }
            }
            SignatureScheme::PocketSchnorr25519 | SignatureScheme::Ed25519 => {
                let secret =
                    Scalar::hash_from_parts("XCR.FAST_SIG.SK.V2", &[&[scheme as u8], &master_seed]);
                let pk_bytes = EdwardsPoint::mul_basepoint_ct(&secret).to_bytes();
                Self {
                    scheme,
                    inner: KeypairInner::FastSchnorr { secret },
                    public: PublicKey {
                        scheme,
                        merkle_root: Hash32(pk_bytes),
                    },
                }
            }
            SignatureScheme::WotsPlusMerkle => {
                let mut leaves = Vec::with_capacity(MERKLE_LEAVES);
                for leaf_idx in 0..(MERKLE_LEAVES as u32) {
                    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
                    for chain_idx in 0..(WOTS_CHAINS as u8) {
                        let sk = wots_secret_seed(&master_seed, leaf_idx, chain_idx);
                        let pk = wots_chain_advance(&sk, 0, 15, leaf_idx, chain_idx);
                        let i = chain_idx as usize;
                        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&pk);
                    }
                    leaves.push(domain_hash(
                        WOTS_LEAF_TAG,
                        &[&leaf_idx.to_le_bytes(), &pk_parts],
                    ));
                }
                let mut tree_nodes = vec![leaves];
                for level in 0..MERKLE_HEIGHT {
                    let prev = &tree_nodes[level];
                    let mut next = Vec::with_capacity(prev.len() / 2);
                    for pair in prev.as_chunks::<2>().0 {
                        next.push(domain_hash(
                            WOTS_NODE_TAG,
                            &[pair[0].as_bytes(), pair[1].as_bytes()],
                        ));
                    }
                    tree_nodes.push(next);
                }
                let merkle_root = tree_nodes[MERKLE_HEIGHT][0];
                Self {
                    scheme,
                    inner: KeypairInner::PqWots {
                        master_seed,
                        tree_nodes,
                        next_leaf: 0,
                    },
                    public: PublicKey {
                        scheme,
                        merkle_root,
                    },
                }
            }
        }
    }

    #[inline]
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }

    pub fn address(&self) -> Address {
        self.public.to_address()
    }

    /// `true` for one-time-signature keys ([`SignatureScheme::WotsPlusMerkle`]) that must be
    /// signed with [`Keypair::sign_one_time`].
    #[inline]
    pub const fn is_stateful(&self) -> bool {
        matches!(self.inner, KeypairInner::PqWots { .. })
    }

    /// Signs `message` with a stateless Schnorr key.
    ///
    /// # Panics
    ///
    /// Panics for stateful [`SignatureScheme::WotsPlusMerkle`] keys. Those must use
    /// [`Keypair::sign_one_time`] so every one-time key is durably recorded before use;
    /// silently reusing one would let anyone forge signatures.
    pub fn sign(&mut self, message: &[u8]) -> Signature {
        match &self.inner {
            KeypairInner::FastSchnorr { secret } => {
                let mut aux = os_random_32();
                let sig64 =
                    schnorr_sign_hedged(secret, self.public.merkle_root.as_bytes(), message, &aux);
                zeroize_bytes(&mut aux);
                Signature::FastSchnorr {
                    scheme: self.scheme,
                    sig64,
                }
            }
            KeypairInner::PqWots { .. } => panic!(
                "WotsPlusMerkle keys are stateful one-time-signature keys: use \
                 Keypair::sign_one_time with a durable OneTimeLeafStore"
            ),
            KeypairInner::Hybrid(secret) => {
                let (sig64, ml_dsa_sig) = secret.sign(message);
                Signature::Hybrid {
                    sig64,
                    ml_dsa_sig,
                    key_bundle: None,
                }
            }
        }
    }

    /// The full public key material of a [`SignatureScheme::HybridSchnorr25519MlDsa65`] key
    /// (`None` for other schemes).
    pub fn hybrid_key_bundle(&self) -> Option<&HybridKeyBundle> {
        match &self.inner {
            KeypairInner::Hybrid(secret) => Some(secret.bundle()),
            _ => None,
        }
    }

    /// Signs `message` with a hybrid key **and** embeds its [`HybridKeyBundle`], so verifiers
    /// that have never seen this account can check it with [`PublicKey::verify`] alone (first
    /// spend, D4). Returns `None` for non-hybrid keys.
    pub fn sign_publishing_key_bundle(&mut self, message: &[u8]) -> Option<Signature> {
        let KeypairInner::Hybrid(secret) = &self.inner else {
            return None;
        };
        let (sig64, ml_dsa_sig) = secret.sign(message);
        Some(Signature::Hybrid {
            sig64,
            ml_dsa_sig,
            key_bundle: Some(Box::new(secret.bundle().clone())),
        })
    }

    /// Signs `message` with the next unused WOTS+ one-time key.
    ///
    /// The leaf is reserved through `store` **before** any signature material is computed, so a
    /// crash at any point can only waste a leaf, never reuse one. Refuses to sign (returning an
    /// error and no signature) if the store fails, the key is used up, or the store hands out a
    /// leaf this keypair has already used.
    pub fn sign_one_time<S: OneTimeLeafStore + ?Sized>(
        &mut self,
        message: &[u8],
        store: &mut S,
    ) -> Result<Signature, OneTimeSignError> {
        let root = self.public.merkle_root;
        let KeypairInner::PqWots {
            master_seed,
            tree_nodes,
            next_leaf,
        } = &mut self.inner
        else {
            return Err(OneTimeSignError::NotStateful);
        };

        let leaf_index = store
            .reserve_next_leaf(&root)
            .map_err(OneTimeSignError::StoreFailed)?;
        if leaf_index < *next_leaf {
            return Err(OneTimeSignError::StaleStore {
                reserved: leaf_index,
                already_used_below: *next_leaf,
            });
        }
        if leaf_index >= WOTS_MAX_SIGNATURES {
            *next_leaf = WOTS_MAX_SIGNATURES;
            return Err(OneTimeSignError::Exhausted);
        }
        *next_leaf = leaf_index + 1;

        let digits = wots_message_digits(&root, leaf_index, message);
        let mut chains = Vec::with_capacity(WOTS_CHAINS);
        for chain_idx in 0..(WOTS_CHAINS as u8) {
            let sk = wots_secret_seed(master_seed, leaf_index, chain_idx);
            let steps = digits[chain_idx as usize];
            chains.push(wots_chain_advance(&sk, 0, steps, leaf_index, chain_idx));
        }

        let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);
        let mut idx = leaf_index as usize;
        for level_nodes in tree_nodes.iter().take(MERKLE_HEIGHT) {
            auth_path.push(level_nodes[idx ^ 1]);
            idx >>= 1;
        }
        Ok(Signature::PqWots {
            scheme: self.scheme,
            leaf_index,
            chains,
            auth_path,
        })
    }
}

// `V2` tags: the height-10 tree derives fresh one-time secrets, so no one-time key from the
// earlier 16-leaf (`V1`) trees, some of which were reused, is ever used again for the same seed.
const WOTS_SK_TAG: &str = "XCR.WOTS.SK.V2";
const WOTS_LEAF_TAG: &str = "XCR.WOTS.LEAF.V2";
const WOTS_NODE_TAG: &str = "XCR.WOTS.NODE.V2";

fn wots_secret_seed(master_seed: &[u8; 32], leaf_idx: u32, chain_idx: u8) -> [u8; 32] {
    domain_hash(
        WOTS_SK_TAG,
        &[master_seed, &leaf_idx.to_le_bytes(), &[chain_idx]],
    )
    .0
}

fn wots_chain_advance(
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

fn wots_message_digits(root: &Hash32, leaf_idx: u32, message: &[u8]) -> [u8; WOTS_CHAINS] {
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

// ============================================================================
// X25519 Stealth Addresses with 1-Byte View Tags
// ============================================================================

/// Public stealth address shareable on invoices, profiles and QR codes (`xcrstealth2_...`).
///
/// Quantum-safe (`docs/QUANTUM_READINESS.md` item 9, §6.5): the sender derives each output's shared
/// secret from **both** an X25519 exchange with `scan_pub` and an ML-KEM-768 encapsulation to
/// `scan_kem_ek`, so outputs stay unlinkable unless both are broken. `spend_pub` is the
/// commitment of a hybrid Schnorr + ML-DSA-65 spend key, so claims need both signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthMetaAddress {
    pub scan_pub: [u8; 32],
    /// ML-KEM-768 encapsulation key (1,184 bytes).
    pub scan_kem_ek: Vec<u8>,
    /// Commitment to the hybrid spend key bundle (`HybridKeyBundle::commitment`).
    pub spend_pub: [u8; 32],
}

/// ML-KEM-768 encapsulation key length inside a [`StealthMetaAddress`].
pub const STEALTH_KEM_EK_BYTES: usize = ML_KEM_768.encapsulation_key_bytes;
/// ML-KEM-768 ciphertext length inside a [`StealthOutput`].
pub const STEALTH_KEM_CT_BYTES: usize = ML_KEM_768.ciphertext_bytes;
/// Encoded meta-address length: `scan_pub ‖ scan_kem_ek ‖ spend_pub` (1,248 bytes).
pub const STEALTH_META_ADDRESS_BYTES: usize = 32 + STEALTH_KEM_EK_BYTES + 32;
/// Length of an `xcrstealth2_` URI (2,508 characters): the most any field holding one may store.
pub const STEALTH_URI_MAX_LEN: usize = 12 + 2 * STEALTH_META_ADDRESS_BYTES;

impl StealthMetaAddress {
    pub const URI_PREFIX: &'static str = "xcrstealth2_";

    /// `scan_pub ‖ scan_kem_ek ‖ spend_pub`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STEALTH_META_ADDRESS_BYTES);
        out.extend_from_slice(&self.scan_pub);
        out.extend_from_slice(&self.scan_kem_ek);
        out.extend_from_slice(&self.spend_pub);
        out
    }

    /// Parses `scan_pub ‖ scan_kem_ek ‖ spend_pub`, rejecting an invalid ML-KEM key.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STEALTH_META_ADDRESS_BYTES {
            return None;
        }
        let ek_end = 32 + STEALTH_KEM_EK_BYTES;
        let meta = Self {
            scan_pub: bytes[..32].try_into().ok()?,
            scan_kem_ek: bytes[32..ek_end].to_vec(),
            spend_pub: bytes[ek_end..].try_into().ok()?,
        };
        ML_KEM_768
            .check_encapsulation_key(&meta.scan_kem_ek)
            .then_some(meta)
    }

    /// Formats this meta-address as a shareable `xcrstealth2_<hex>` URI (2,508 characters).
    pub fn to_uri(&self) -> String {
        let bytes = self.to_bytes();
        let mut out = String::with_capacity(Self::URI_PREFIX.len() + bytes.len() * 2);
        out.push_str(Self::URI_PREFIX);
        xcr_types::hex_encode_into(&mut out, &bytes);
        out
    }

    /// Parses a shareable `xcrstealth2_<hex>` URI.
    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.strip_prefix(Self::URI_PREFIX)?;
        if hex_part.len() != STEALTH_META_ADDRESS_BYTES * 2 {
            return None;
        }
        let bytes = xcr_types::decode_hex_vec(hex_part)?;
        Self::from_bytes(&bytes)
    }

    /// Prefix of a short code: the 32-byte id of a published meta-address, small enough for an
    /// instantly scannable QR code.
    pub const SHORT_CODE_PREFIX: &'static str = "xcrsid1_";

    /// Content address of this meta-address. Nodes store published addresses under it, and a
    /// payer checks that whatever a node returns hashes to it, so a node can't substitute its own.
    pub fn id(&self) -> Hash32 {
        stealth_address_id(&self.to_bytes())
    }

    /// `xcrsid1_<64-hex id>`: a short stand-in for this address once it has been published.
    pub fn short_code(&self) -> String {
        format!("{}{}", Self::SHORT_CODE_PREFIX, self.id().to_hex())
    }
}

/// The id of an encoded meta-address (`StealthMetaAddress::to_bytes`): its short-code content address.
pub fn stealth_address_id(meta_bytes: &[u8]) -> Hash32 {
    domain_hash("XCR.STEALTH.ADDRESS_ID.V1", &[meta_bytes])
}

/// Parses an `xcrsid1_<64-hex>` short code into the id it names.
pub fn parse_stealth_short_code(code: &str) -> Option<Hash32> {
    let hex = code
        .trim()
        .strip_prefix(StealthMetaAddress::SHORT_CODE_PREFIX)?;
    (hex.len() == 64).then(|| xcr_types::decode_hex_array::<32>(hex).map(Hash32))?
}

/// On-chain stealth output header: the sender's ephemeral X25519 key, the ML-KEM-768 ciphertext
/// to the recipient, a 1-byte view tag for fast filtering, and the one-time address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutput {
    pub ephemeral_pub: [u8; 32],
    /// ML-KEM-768 ciphertext (1,088 bytes).
    pub kem_ciphertext: Vec<u8>,
    pub view_tag: u8,
    pub one_time_address: Address,
}

/// Recipient's private stealth keys: X25519 + ML-KEM-768 scanning keys and a hybrid spend key.
#[derive(Clone)]
pub struct StealthKeypair {
    scan_secret: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
    spend_seed: [u8; 32],
    spend_kp: Keypair,
    meta: StealthMetaAddress,
}

impl Drop for StealthKeypair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scan_secret);
        zeroize_bytes(&mut self.spend_seed);
    }
}

/// Combines both shared secrets with the transcript into the output's key-derivation value.
fn stealth_kdf(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    spend_pub: &[u8; 32],
) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.SHARED.V2",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            spend_pub,
        ],
    )
}

/// Derives an independent 32-byte memo encryption key from `(x25519_shared, kem_shared)` so
/// publishing `kdf` on-chain when claiming a stealth output NEVER reveals encrypted memo contents!
fn stealth_memo_key(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    kem_ciphertext: &[u8],
    spend_pub: &[u8; 32],
) -> [u8; 32] {
    domain_hash(
        "XCR.STEALTH.MEMO_KEY.V2",
        &[
            x25519_shared,
            kem_shared,
            ephemeral_pub,
            kem_ciphertext,
            spend_pub,
        ],
    )
    .0
}

fn one_time_address(spend_pub: &[u8; 32], kdf: &[u8; 32]) -> Address {
    Address(domain_hash("XCR.STEALTH.OT_ADDR.V2", &[spend_pub, kdf]).0)
}

fn claim_message(one_time_address: &Address, claimant_pocket: &Address) -> Hash32 {
    domain_hash(
        "XCR.STEALTH.CLAIM_MSG.V2",
        &[one_time_address.as_bytes(), claimant_pocket.as_bytes()],
    )
}

impl StealthKeypair {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let scan_secret = domain_hash("XCR.STEALTH.SCAN_SK.V1", &[seed]).0;
        let scan_pub = x25519_basepoint(&scan_secret);
        let mut kem_d = domain_hash("XCR.STEALTH.SCAN_KEM_D.V1", &[seed]).0;
        let mut kem_z = domain_hash("XCR.STEALTH.SCAN_KEM_Z.V1", &[seed]).0;
        let (scan_kem_ek, scan_kem_dk) = ML_KEM_768.keygen_internal(&kem_d, &kem_z);
        kem_d.fill(0);
        kem_z.fill(0);
        let prepared_kem_dk = ML_KEM_768
            .prepare_decapsulation_key(&scan_kem_dk)
            .expect("valid ML-KEM-768 decapsulation key");
        let spend_seed = domain_hash("XCR.STEALTH.SPEND_SEED.V2", &[seed]).0;
        let spend_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, spend_seed);
        let spend_pub = spend_kp.public_key().merkle_root.0;
        Self {
            scan_secret,
            prepared_kem_dk,
            spend_seed,
            spend_kp,
            meta: StealthMetaAddress {
                scan_pub,
                scan_kem_ek,
                spend_pub,
            },
        }
    }

    #[inline]
    pub fn meta_address(&self) -> StealthMetaAddress {
        self.meta.clone()
    }

    /// [`Self::scan_and_open`] for many outputs at once, spread across the machine's cores.
    /// Uses [`PreparedMlKemDecapsKey`] so `H(ek)`, `byte_decode`, and `Shake128` matrix `Â`
    /// sampling are precomputed once instead of repeated per output.
    pub fn scan_and_open_many(&self, outputs: &[StealthOutput]) -> Vec<Option<[u8; 32]>> {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 16);
        if outputs.len() < 16 || threads == 1 {
            return outputs.iter().map(|o| self.scan_and_open(o)).collect();
        }
        let chunk = outputs.len().div_ceil(threads);
        std::thread::scope(|s| {
            let handles: Vec<_> = outputs
                .chunks(chunk)
                .map(|c| {
                    s.spawn(move || c.iter().map(|o| self.scan_and_open(o)).collect::<Vec<_>>())
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect()
        })
    }

    /// Scans an announced output and returns `(kdf, memo_key)` on a match, where `memo_key` is
    /// cryptographically separated from `kdf` so on-chain claim proofs never expose encrypted memos.
    pub fn scan_and_open_with_memo_key(
        &self,
        output: &StealthOutput,
    ) -> Option<([u8; 32], [u8; 32])> {
        let mut shared = x25519(&self.scan_secret, &output.ephemeral_pub);
        if ct_eq_slice(&shared, &[0u8; 32]) {
            return None;
        }
        let mut kem_shared = ML_KEM_768
            .decapsulate_prepared(&self.prepared_kem_dk, &output.kem_ciphertext)
            .ok()?;
        let kdf = stealth_kdf(
            &shared,
            &kem_shared,
            &output.ephemeral_pub,
            &output.kem_ciphertext,
            &self.meta.spend_pub,
        );
        if kdf.0[0] != output.view_tag
            || one_time_address(&self.meta.spend_pub, &kdf.0) != output.one_time_address
        {
            zeroize_bytes(&mut shared);
            zeroize_bytes(&mut kem_shared);
            return None;
        }
        let memo_key = stealth_memo_key(
            &shared,
            &kem_shared,
            &output.ephemeral_pub,
            &output.kem_ciphertext,
            &self.meta.spend_pub,
        );
        zeroize_bytes(&mut shared);
        zeroize_bytes(&mut kem_shared);
        Some((kdf.0, memo_key))
    }

    /// Scans an announced output: recomputes the shared secret from both the X25519 exchange
    /// and ML-KEM decapsulation, filters on the view tag, checks the one-time address, and
    /// returns the `kdf` witness on a match.
    pub fn scan_and_open(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        self.scan_and_open_with_memo_key(output).map(|(kdf, _)| kdf)
    }

    /// Parallel batch version of [`Self::scan_and_open_with_memo_key`].
    pub fn scan_and_open_many_with_memo_key(
        &self,
        outputs: &[StealthOutput],
    ) -> Vec<Option<([u8; 32], [u8; 32])>> {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 16);
        if outputs.len() < 16 || threads == 1 {
            return outputs
                .iter()
                .map(|o| self.scan_and_open_with_memo_key(o))
                .collect();
        }
        let chunk = outputs.len().div_ceil(threads);
        std::thread::scope(|s| {
            let handles: Vec<_> = outputs
                .chunks(chunk)
                .map(|c| {
                    s.spawn(move || {
                        c.iter()
                            .map(|o| self.scan_and_open_with_memo_key(o))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect()
        })
    }

    /// Scans an output and returns its one-time spending seed on a match.
    pub fn scan_output(&self, output: &StealthOutput) -> Option<[u8; 32]> {
        let kdf = self.scan_and_open(output)?;
        Some(domain_hash("XCR.STEALTH.OT_SPEND_SEED.V2", &[&self.spend_seed, &kdf]).0)
    }

    /// Signs the claim sweeping `one_time_address` into `claimant_pocket` with the hybrid spend
    /// key. The signature embeds the spend key bundle (5,359 bytes), so it verifies from the
    /// 32-byte `spend_pub` alone.
    pub fn sign_claim(&self, one_time_address: &Address, claimant_pocket: &Address) -> Vec<u8> {
        let msg = claim_message(one_time_address, claimant_pocket);
        let mut kp = self.spend_kp.clone();
        kp.sign_publishing_key_bundle(msg.as_bytes())
            .expect("stealth spend keys are hybrid")
            .to_bytes()
    }
}

/// Verifies a stealth claim: `one_time_address` must be derived from `(spend_pub, kdf)`, and
/// `claim_signature` must be a valid hybrid (Schnorr **and** ML-DSA-65) signature by the spend key
/// committed to by `spend_pub`. Even the sender, who knows `kdf`, can't claim.
pub fn verify_stealth_claim(
    one_time_address: &Address,
    claimant_pocket: &Address,
    spend_pub: &[u8; 32],
    kdf: &[u8; 32],
    claim_signature: &[u8],
) -> bool {
    if one_time_address_for(spend_pub, kdf) != *one_time_address
        || claim_signature.len() > HYBRID_SIGNATURE_WITH_KEY_BYTES
    {
        return false;
    }
    let spend_key = PublicKey {
        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
        merkle_root: Hash32(*spend_pub),
    };
    let msg = claim_message(one_time_address, claimant_pocket);
    Signature::from_bytes(claim_signature).is_some_and(|sig| spend_key.verify(msg.as_bytes(), &sig))
}

/// The one-time address for `(spend_pub, kdf)`.
pub fn one_time_address_for(spend_pub: &[u8; 32], kdf: &[u8; 32]) -> Address {
    one_time_address(spend_pub, kdf)
}

/// Sender side: derives an unlinkable stealth destination from `recipient`'s public keys and
/// returns `(output, kdf, memo_key)` where `memo_key` is cryptographically independent of the
/// on-chain claim witness `kdf`.
pub fn derive_stealth_output_with_memo_key(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32], [u8; 32])> {
    let mut ephemeral_secret = domain_hash("XCR.STEALTH.EPH_SK.V1", &[ephemeral_seed]).0;
    let ephemeral_pub = x25519_basepoint(&ephemeral_secret);
    let mut shared = x25519(&ephemeral_secret, &recipient.scan_pub);
    zeroize_bytes(&mut ephemeral_secret);
    if ct_eq_slice(&shared, &[0u8; 32]) {
        return None;
    }
    let mut kem_m = domain_hash("XCR.STEALTH.KEM_M.V1", &[ephemeral_seed]).0;
    let encapsulated = ML_KEM_768.encapsulate_internal(&recipient.scan_kem_ek, &kem_m);
    zeroize_bytes(&mut kem_m);
    let (mut kem_shared, kem_ciphertext) = encapsulated.ok()?;
    let kdf = stealth_kdf(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.spend_pub,
    );
    let memo_key = stealth_memo_key(
        &shared,
        &kem_shared,
        &ephemeral_pub,
        &kem_ciphertext,
        &recipient.spend_pub,
    );
    zeroize_bytes(&mut shared);
    zeroize_bytes(&mut kem_shared);
    Some((
        StealthOutput {
            ephemeral_pub,
            kem_ciphertext,
            view_tag: kdf.0[0],
            one_time_address: one_time_address(&recipient.spend_pub, &kdf.0),
        },
        kdf.0,
        memo_key,
    ))
}

/// Sender side: derives an unlinkable stealth destination from `recipient`'s public keys and
/// returns it with the `kdf` witness. `None` if the recipient's ML-KEM or X25519 key is invalid.
pub fn derive_stealth_output(
    recipient: &StealthMetaAddress,
    ephemeral_seed: &[u8; 32],
) -> Option<(StealthOutput, [u8; 32])> {
    derive_stealth_output_with_memo_key(recipient, ephemeral_seed).map(|(out, kdf, _)| (out, kdf))
}

/// Maximum UTF-8 byte length of an end-to-end encrypted stealth payment memo (`64` bytes).
pub const MAX_STEALTH_MEMO_BYTES: usize = 64;

/// Encrypts a short invoice/receipt memo (`<= 64` UTF-8 bytes) using the ephemeral X25519 stealth
/// shared `kdf` (`[ciphertext (1..=64B) || mac16 (16B)]`). Returns empty `Vec` if `memo` is empty.
pub fn encrypt_stealth_memo(kdf: &[u8; 32], memo: &str) -> Vec<u8> {
    let trimmed = memo.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut end = trimmed.len().min(MAX_STEALTH_MEMO_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let pt = &trimmed.as_bytes()[..end];
    if pt.is_empty() {
        return Vec::new();
    }
    let ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[0u8]]).0;
    let ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[1u8]]).0;
    let mut ct = Vec::with_capacity(pt.len() + 16);
    for (i, &b) in pt.iter().enumerate() {
        let k = if i < 32 { ks0[i] } else { ks1[i - 32] };
        ct.push(b ^ k);
    }
    let mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[kdf, &ct]).0;
    ct.extend_from_slice(&mac[..16]);
    ct
}

/// Authenticates and decrypts an end-to-end encrypted stealth payment memo using `kdf`.
pub fn decrypt_stealth_memo(kdf: &[u8; 32], sealed: &[u8]) -> Option<String> {
    if sealed.len() < 17 || sealed.len() > MAX_STEALTH_MEMO_BYTES + 16 {
        return None;
    }
    let ct_len = sealed.len() - 16;
    let ct = &sealed[..ct_len];
    let tag = &sealed[ct_len..];
    let expected_mac = domain_hash("XCR.STEALTH.MEMO_MAC.V1", &[kdf, ct]).0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        return None;
    }
    let ks0 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[0u8]]).0;
    let ks1 = domain_hash("XCR.STEALTH.MEMO_ENC.V1", &[kdf, &[1u8]]).0;
    let mut pt = Vec::with_capacity(ct_len);
    for (i, &b) in ct.iter().enumerate() {
        let k = if i < 32 { ks0[i] } else { ks1[i - 32] };
        pt.push(b ^ k);
    }
    String::from_utf8(pt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            Hash32(sha256(b"")).to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Hash32(sha256(b"abc")).to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn x25519_matches_rfc7748_section_6_1_vector() {
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let bob_priv: [u8; 32] = [
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80,
            0x0e, 0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27,
            0xff, 0x88, 0xe0, 0xeb,
        ];
        let alice_pub = x25519_basepoint(&alice_priv);
        let bob_pub = x25519_basepoint(&bob_priv);
        let shared_ab = x25519(&alice_priv, &bob_pub);
        let shared_ba = x25519(&bob_priv, &alice_pub);
        assert_eq!(shared_ab, shared_ba);
        assert_eq!(
            Hash32(shared_ab).to_hex(),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn asymmetric_wots_merkle_signature_and_tamper_rejection() {
        // Fast 65-byte Schnorr Pocket signature:
        let mut fast_kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x42; 32]);
        let fast_pk = fast_kp.public_key();
        let msg = b"FastTransfer: 25.000000 XCR";
        let fast_sig = fast_kp.sign(msg);
        assert_eq!(fast_sig.to_bytes().len(), 65);
        assert!(fast_pk.verify(msg, &fast_sig));
        assert!(!fast_pk.verify(b"FastTransfer: 250.000000 XCR", &fast_sig));
        let fast_dec = Signature::from_bytes(&fast_sig.to_bytes()).unwrap();
        assert!(fast_pk.verify(msg, &fast_dec));

        // Hash-based 2,469-byte WOTS+/Merkle Vault guardian signature:
        let mut pq_kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x43; 32]);
        let mut store = EphemeralLeafStore::default();
        let pq_pk = pq_kp.public_key();
        let pq_sig = pq_kp.sign_one_time(msg, &mut store).unwrap();
        assert_eq!(pq_sig.to_bytes().len(), WOTS_SIGNATURE_BYTES);
        assert_eq!(WOTS_SIGNATURE_BYTES, 2_469);
        assert!(pq_pk.verify(msg, &pq_sig));
        assert!(!pq_pk.verify(b"FastTransfer: 250.000000 XCR", &pq_sig));
        let pq_dec = Signature::from_bytes(&pq_sig.to_bytes()).unwrap();
        assert!(pq_pk.verify(msg, &pq_dec));

        // A WOTS+ signature relabelled as another scheme, or a truncated one, never decodes.
        let mut relabelled = pq_sig.to_bytes();
        relabelled[0] = SignatureScheme::Ed25519 as u8;
        assert!(Signature::from_bytes(&relabelled).is_none());
        assert!(Signature::from_bytes(&pq_sig.to_bytes()[..WOTS_SIGNATURE_BYTES - 32]).is_none());
    }

    /// Test store that starts at an arbitrary leaf, can fail on demand, and logs every leaf it
    /// hands out.
    struct ScriptedLeafStore {
        next: u32,
        fail: bool,
        handed_out: Vec<u32>,
    }

    impl ScriptedLeafStore {
        fn starting_at(next: u32) -> Self {
            Self {
                next,
                fail: false,
                handed_out: Vec::new(),
            }
        }
    }

    impl OneTimeLeafStore for ScriptedLeafStore {
        fn reserve_next_leaf(&mut self, _key_root: &Hash32) -> Result<u32, String> {
            if self.fail {
                return Err(String::from("disk full"));
            }
            let leaf = self.next;
            self.next = self.next.saturating_add(1);
            self.handed_out.push(leaf);
            Ok(leaf)
        }
    }

    fn leaf_of(sig: &Signature) -> u32 {
        match sig {
            Signature::PqWots { leaf_index, .. } => *leaf_index,
            _ => panic!("expected a WOTS+ signature"),
        }
    }

    #[test]
    fn wots_one_time_keys_are_never_reused_across_restarts_and_clones() {
        let seed = [0x5a; 32];
        let mut store = EphemeralLeafStore::default();
        let mut kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, seed);
        let pk = kp.public_key();
        assert!(kp.is_stateful());

        let s0 = kp.sign_one_time(b"recovery #1", &mut store).unwrap();
        let s1 = kp.sign_one_time(b"recovery #2", &mut store).unwrap();
        assert_eq!((leaf_of(&s0), leaf_of(&s1)), (0, 1));

        // The original bug: rebuilding the keypair from its seed (e.g. after an app restart)
        // started again at leaf 0. With the store as the source of truth it continues.
        let mut rebuilt = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, seed);
        assert_eq!(rebuilt.public_key(), pk);
        let s2 = rebuilt.sign_one_time(b"recovery #3", &mut store).unwrap();
        assert_eq!(leaf_of(&s2), 2);

        // Clones sharing a store never collide either.
        let mut clone = rebuilt.clone();
        let s3 = clone.sign_one_time(b"recovery #4", &mut store).unwrap();
        let s4 = rebuilt.sign_one_time(b"recovery #5", &mut store).unwrap();
        assert_eq!((leaf_of(&s3), leaf_of(&s4)), (3, 4));

        for (msg, sig) in [
            (&b"recovery #1"[..], &s0),
            (b"recovery #2", &s1),
            (b"recovery #3", &s2),
            (b"recovery #4", &s3),
            (b"recovery #5", &s4),
        ] {
            assert!(pk.verify(msg, sig));
        }
    }

    #[test]
    fn wots_refuses_to_sign_on_stale_failed_or_exhausted_store() {
        let mut kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x6b; 32]);
        let pk = kp.public_key();

        // Use leaves 0..=2, then present a store that was reset back to 0.
        let mut store = ScriptedLeafStore::starting_at(0);
        for _ in 0..3 {
            kp.sign_one_time(b"vault", &mut store).unwrap();
        }
        let mut reset_store = ScriptedLeafStore::starting_at(0);
        assert_eq!(
            kp.sign_one_time(b"forged?", &mut reset_store),
            Err(OneTimeSignError::StaleStore {
                reserved: 0,
                already_used_below: 3
            })
        );

        // A failing store means no signature at all.
        store.fail = true;
        assert_eq!(
            kp.sign_one_time(b"vault", &mut store),
            Err(OneTimeSignError::StoreFailed(String::from("disk full")))
        );

        // The final leaf works; the one after it is refused instead of wrapping to leaf 0.
        let mut fresh = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x6b; 32]);
        let mut near_end = ScriptedLeafStore::starting_at(WOTS_MAX_SIGNATURES - 1);
        let last = fresh.sign_one_time(b"last", &mut near_end).unwrap();
        assert_eq!(leaf_of(&last), WOTS_MAX_SIGNATURES - 1);
        assert!(pk.verify(b"last", &last));
        assert_eq!(
            fresh.sign_one_time(b"one more", &mut near_end),
            Err(OneTimeSignError::Exhausted)
        );
        assert_eq!(
            fresh.sign_one_time(b"one more", &mut near_end),
            Err(OneTimeSignError::Exhausted)
        );

        // EphemeralLeafStore also stops at the end instead of wrapping.
        let mut eph = EphemeralLeafStore {
            next: vec![(pk.merkle_root, WOTS_MAX_SIGNATURES)],
        };
        assert_eq!(
            fresh.sign_one_time(b"x", &mut eph),
            Err(OneTimeSignError::Exhausted)
        );

        // Out-of-range leaf indexes never verify.
        let Signature::PqWots {
            scheme,
            chains,
            auth_path,
            ..
        } = last
        else {
            unreachable!()
        };
        let bogus = Signature::PqWots {
            scheme,
            leaf_index: WOTS_MAX_SIGNATURES,
            chains,
            auth_path,
        };
        assert!(!pk.verify(b"last", &bogus));

        // Stateless keys reject the one-time API.
        let mut fast = Keypair::from_seed(SignatureScheme::Ed25519, [0x01; 32]);
        assert_eq!(
            fast.sign_one_time(b"x", &mut EphemeralLeafStore::default()),
            Err(OneTimeSignError::NotStateful)
        );
    }

    #[test]
    #[should_panic(expected = "stateful one-time-signature keys")]
    fn wots_keys_cannot_use_the_stateless_sign_api() {
        let mut kp = Keypair::from_seed(SignatureScheme::WotsPlusMerkle, [0x7c; 32]);
        let _ = kp.sign(b"would silently reuse leaf 0");
    }

    #[test]
    fn parallel_stealth_scan_matches_the_serial_scan() {
        let bob = StealthKeypair::from_seed(&[0x11; 32]);
        let carol = StealthKeypair::from_seed(&[0x22; 32]);
        let outputs: Vec<StealthOutput> = (0..40u8)
            .map(|i| {
                let to = if i % 3 == 0 { &bob } else { &carol };
                derive_stealth_output(&to.meta_address(), &[i; 32])
                    .unwrap()
                    .0
            })
            .collect();
        let serial: Vec<_> = outputs.iter().map(|o| bob.scan_and_open(o)).collect();
        assert_eq!(bob.scan_and_open_many(&outputs), serial);
        assert_eq!(serial.iter().filter(|m| m.is_some()).count(), 14);
        assert!(bob.scan_and_open_many(&[]).is_empty());
    }

    #[test]
    fn stealth_address_roundtrip_and_unlinkability() {
        let bob = StealthKeypair::from_seed(&[0x11; 32]);
        let carol = StealthKeypair::from_seed(&[0x22; 32]);

        let (out1, kdf1) = derive_stealth_output(&bob.meta_address(), &[0xaa; 32]).unwrap();
        let (out2, _) = derive_stealth_output(&bob.meta_address(), &[0xbb; 32]).unwrap();
        assert_ne!(out1.one_time_address, out2.one_time_address);
        assert_eq!(out1.kem_ciphertext.len(), STEALTH_KEM_CT_BYTES);
        assert_eq!(bob.scan_and_open(&out1), Some(kdf1));
        assert!(bob.scan_output(&out2).is_some());
        assert!(carol.scan_output(&out1).is_none());
    }

    #[test]
    fn short_codes_name_exactly_one_address() {
        let a = StealthKeypair::from_seed(&[0x41; 32]).meta_address();
        let b = StealthKeypair::from_seed(&[0x42; 32]).meta_address();
        let code = a.short_code();
        assert!(code.starts_with("xcrsid1_"));
        assert_eq!(code.len(), 8 + 64);
        assert_eq!(parse_stealth_short_code(&code), Some(a.id()));
        assert_eq!(a.id(), stealth_address_id(&a.to_bytes()));
        assert_ne!(a.id(), b.id());
        for bad in [
            "xcrsid1_",
            &code[..code.len() - 1],
            &format!("{code}0"),
            &code.replacen("xcrsid1_", "xcrsid2_", 1),
            &format!("xcrsid1_{}", "zz".repeat(32)),
        ] {
            assert_eq!(parse_stealth_short_code(bad), None, "{bad}");
        }
    }

    #[test]
    fn hybrid_stealth_needs_both_secrets_and_a_hybrid_claim() {
        let bob = StealthKeypair::from_seed(&[0x31; 32]);
        let meta = bob.meta_address();

        // URI round trip; old Schnorr-only addresses and broken ML-KEM keys are refused.
        let uri = meta.to_uri();
        assert!(uri.starts_with("xcrstealth2_"));
        assert_eq!(uri.len(), 12 + 2 * STEALTH_META_ADDRESS_BYTES);
        assert_eq!(StealthMetaAddress::from_uri(&uri), Some(meta.clone()));
        assert!(
            StealthMetaAddress::from_uri(&format!("xcrstealth1_{}", "ab".repeat(64))).is_none()
        );
        let mut bad = meta.to_bytes();
        bad[32..34].copy_from_slice(&[0xff, 0xff]);
        assert!(StealthMetaAddress::from_bytes(&bad).is_none());

        let (out, kdf) = derive_stealth_output(&meta, &[0x01; 32]).unwrap();
        // Tampering with either half of the key exchange breaks the match: a quantum attacker who
        // recovers the X25519 secret still lacks the ML-KEM secret, and vice versa.
        let mut kem_tampered = out.clone();
        kem_tampered.kem_ciphertext[3] ^= 1;
        assert!(bob.scan_and_open(&kem_tampered).is_none());
        let mut dh_tampered = out.clone();
        dh_tampered.ephemeral_pub = x25519_basepoint(&[0x55; 32]);
        assert!(bob.scan_and_open(&dh_tampered).is_none());

        // Claims need the hybrid spend key.
        let pocket = Address([0x77; 32]);
        let sig = bob.sign_claim(&out.one_time_address, &pocket);
        assert_eq!(sig.len(), HYBRID_SIGNATURE_WITH_KEY_BYTES);
        assert!(verify_stealth_claim(
            &out.one_time_address,
            &pocket,
            &meta.spend_pub,
            &kdf,
            &sig
        ));
        // ...for this pocket and output only.
        assert!(!verify_stealth_claim(
            &out.one_time_address,
            &Address([0x78; 32]),
            &meta.spend_pub,
            &kdf,
            &sig
        ));
        let (other, other_kdf) = derive_stealth_output(&meta, &[0x02; 32]).unwrap();
        assert!(!verify_stealth_claim(
            &other.one_time_address,
            &pocket,
            &meta.spend_pub,
            &other_kdf,
            &sig
        ));
        // The sender knows kdf but not the spend key: another key's signature fails.
        let mallory = StealthKeypair::from_seed(&[0x32; 32]);
        let forged = mallory.sign_claim(&out.one_time_address, &pocket);
        assert!(!verify_stealth_claim(
            &out.one_time_address,
            &pocket,
            &meta.spend_pub,
            &kdf,
            &forged
        ));
        // A corrupted ML-DSA half alone is enough to reject.
        let mut half = sig.clone();
        half[100] ^= 1;
        assert!(!verify_stealth_claim(
            &out.one_time_address,
            &pocket,
            &meta.spend_pub,
            &kdf,
            &half
        ));
    }

    #[test]
    fn sha256_streaming_and_wots_chain_match_reference() {
        let mut msg = Vec::with_capacity(512);
        for i in 0..512u16 {
            msg.push((i.wrapping_mul(37) ^ 0x5a) as u8);
        }
        for len in [
            0usize, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 128, 257, 512,
        ] {
            let one_shot = sha256(&msg[..len]);
            let mut chunked = Sha256::new();
            for chunk in msg[..len].chunks(7) {
                chunked.update(chunk);
            }
            assert_eq!(one_shot, chunked.finalize());
        }

        let start = [0x9du8; 32];
        let mut expected = start;
        for step in 3u8..(3 + 11) {
            expected = domain_hash(
                "XCR.WOTS.STEP.V1",
                &[&expected, &7u32.to_le_bytes(), &[42u8, step]],
            )
            .0;
        }
        assert_eq!(wots_chain_advance(&start, 3, 11, 7, 42), expected);
    }
}
