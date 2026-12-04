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

//! Argon2 (RFC 9106, version `0x13`), in safe Rust: the memory-hard password hash behind wallet
//! keystores and cash-link PINs.
//!
//! Argon2id is the variant to use ([`argon2id`]); Argon2d and Argon2i are here only so the
//! implementation can be checked against all three RFC 9106 §5 test vectors. Lanes are filled one
//! after another on the calling thread, so `p` changes the result but not the wall-clock time.
//!
//! Why Argon2id and not a home-made scratchpad: every block of `m` KiB is written in full with
//! BLAKE2b-based compression and read back `t` times along a data-dependent path, so an attacker
//! cannot trade memory for time (or checkpoint a cheap generator, as with the earlier
//! `XCRENC03` mixer) without paying the RFC's proven penalty.

use crate::blake2b::{Blake2b, blake2b_into};

/// Argon2 version implemented (RFC 9106 §3.1: `0x13`).
pub const ARGON2_VERSION: u32 = 0x13;
/// Words in one 1 KiB block.
const QWORDS: usize = 128;
/// Slices per pass (`SL` in RFC 9106).
const SYNC_POINTS: u32 = 4;
/// Pseudo-random addresses per address block (Argon2i/Argon2id).
const ADDRESSES_IN_BLOCK: usize = 128;

type Block = [u64; QWORDS];

/// Which Argon2 variant (RFC 9106 §3.1 type `y`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Argon2Variant {
    /// Data-dependent addressing throughout (`y = 0`). Test vectors only.
    D = 0,
    /// Data-independent addressing throughout (`y = 1`). Test vectors only.
    I = 1,
    /// Independent for the first half of the first pass, dependent after (`y = 2`). Use this.
    Id = 2,
}

/// Cost parameters: memory in KiB (`m`), passes (`t`) and lanes (`p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Why Argon2 refused its inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Argon2Error {
    /// `p` is 0 or above `2^24 - 1`.
    Lanes,
    /// `t` is 0.
    Passes,
    /// `m` is below `8 * p` KiB.
    Memory,
    /// The salt is shorter than 8 bytes.
    SaltTooShort,
    /// The tag is shorter than 4 bytes.
    OutputTooShort,
}

impl core::fmt::Display for Argon2Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Lanes => "Argon2 lanes must be 1..=16777215",
            Self::Passes => "Argon2 needs at least one pass",
            Self::Memory => "Argon2 memory must be at least 8 KiB per lane",
            Self::SaltTooShort => "Argon2 salt must be at least 8 bytes",
            Self::OutputTooShort => "Argon2 tag must be at least 4 bytes",
        })
    }
}

impl Argon2Params {
    /// Checks the RFC 9106 §3.1 limits.
    pub fn validate(&self) -> Result<(), Argon2Error> {
        if self.p == 0 || self.p > 0x00ff_ffff {
            return Err(Argon2Error::Lanes);
        }
        if self.t == 0 {
            return Err(Argon2Error::Passes);
        }
        if u64::from(self.m_kib) < 8 * u64::from(self.p) {
            return Err(Argon2Error::Memory);
        }
        Ok(())
    }
}

/// `H'` (RFC 9106 §3.3): BLAKE2b stretched to any output length.
fn h_prime(parts: &[&[u8]], out: &mut [u8]) {
    let len = (out.len() as u32).to_le_bytes();
    if out.len() <= 64 {
        let mut h = Blake2b::new(out.len());
        h.update(&len);
        for p in parts {
            h.update(p);
        }
        h.finalize_into(out);
        return;
    }
    let r = out.len().div_ceil(32) - 2;
    let mut v = [0u8; 64];
    let mut h = Blake2b::new(64);
    h.update(&len);
    for p in parts {
        h.update(p);
    }
    h.finalize_into(&mut v);
    out[..32].copy_from_slice(&v[..32]);
    for i in 1..r {
        let prev = v;
        blake2b_into(&[&prev], &mut v);
        out[i * 32..i * 32 + 32].copy_from_slice(&v[..32]);
    }
    let tail = out.len() - 32 * r;
    let prev = v;
    blake2b_into(&[&prev], &mut out[32 * r..32 * r + tail]);
    crate::zeroize_bytes(&mut v);
}

#[inline(always)]
fn bla_mka(x: u64, y: u64) -> u64 {
    let m = 0xffff_ffffu64;
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul((x & m).wrapping_mul(y & m)))
}

#[inline(always)]
fn gb(v: &mut Block, a: usize, b: usize, c: usize, d: usize) {
    v[a] = bla_mka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = bla_mka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = bla_mka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = bla_mka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The permutation `P` on sixteen words given by their indices.
#[inline(always)]
fn round(v: &mut Block, i: [usize; 16]) {
    gb(v, i[0], i[4], i[8], i[12]);
    gb(v, i[1], i[5], i[9], i[13]);
    gb(v, i[2], i[6], i[10], i[14]);
    gb(v, i[3], i[7], i[11], i[15]);
    gb(v, i[0], i[5], i[10], i[15]);
    gb(v, i[1], i[6], i[11], i[12]);
    gb(v, i[2], i[7], i[8], i[13]);
    gb(v, i[3], i[4], i[9], i[14]);
}

/// Compression `G` (RFC 9106 §3.5). Writes `G(x, y)` into `out`, or `out ^ G(x, y)` when `xor`.
fn fill_block(x: &Block, y: &Block, out: &mut Block, xor: bool) {
    let mut r = [0u64; QWORDS];
    for k in 0..QWORDS {
        r[k] = x[k] ^ y[k];
    }
    let mut tmp = r;
    if xor {
        for k in 0..QWORDS {
            tmp[k] ^= out[k];
        }
    }
    // Rows: eight 16-word rows.
    for i in 0..8 {
        let b = 16 * i;
        round(&mut r, core::array::from_fn(|k| b + k));
    }
    // Columns: words 2i, 2i+1, 2i+16, 2i+17, ... 2i+112, 2i+113.
    for i in 0..8 {
        let b = 2 * i;
        round(&mut r, core::array::from_fn(|k| b + (k / 2) * 16 + (k % 2)));
    }
    for k in 0..QWORDS {
        out[k] = tmp[k] ^ r[k];
    }
}

fn block_from_bytes(bytes: &[u8; 1024]) -> Block {
    core::array::from_fn(|k| u64::from_le_bytes(bytes[k * 8..k * 8 + 8].try_into().expect("8")))
}

struct Instance {
    memory: Vec<Block>,
    lanes: u32,
    lane_length: u32,
    segment_length: u32,
    passes: u32,
    variant: Argon2Variant,
}

impl Instance {
    fn index_alpha(&self, pass: u32, slice: u32, index: u32, pseudo: u32, same_lane: bool) -> u32 {
        let seg = self.segment_length;
        let area: u32 = if pass == 0 {
            if slice == 0 {
                index - 1
            } else if same_lane {
                slice * seg + index - 1
            } else if index == 0 {
                slice * seg - 1
            } else {
                slice * seg
            }
        } else if same_lane {
            self.lane_length - seg + index - 1
        } else if index == 0 {
            self.lane_length - seg - 1
        } else {
            self.lane_length - seg
        };
        let mut rel = u64::from(pseudo);
        rel = (rel * rel) >> 32;
        let rel = u64::from(area) - 1 - ((u64::from(area) * rel) >> 32);
        let start = if pass != 0 && slice != SYNC_POINTS - 1 {
            (slice + 1) * seg
        } else {
            0
        };
        ((u64::from(start) + rel) % u64::from(self.lane_length)) as u32
    }

    fn fill_segment(&mut self, pass: u32, lane: u32, slice: u32) {
        let independent = match self.variant {
            Argon2Variant::I => true,
            Argon2Variant::D => false,
            Argon2Variant::Id => pass == 0 && slice < SYNC_POINTS / 2,
        };
        let zero: Block = [0; QWORDS];
        let mut input: Block = [0; QWORDS];
        let mut address: Block = [0; QWORDS];
        if independent {
            input[0] = u64::from(pass);
            input[1] = u64::from(lane);
            input[2] = u64::from(slice);
            input[3] = self.memory.len() as u64;
            input[4] = u64::from(self.passes);
            input[5] = self.variant as u64;
        }
        let next_addresses = |input: &mut Block, address: &mut Block| {
            input[6] += 1;
            let mut tmp = [0u64; QWORDS];
            fill_block(&zero, input, &mut tmp, false);
            fill_block(&zero, &tmp, address, false);
        };
        let mut start = 0u32;
        if pass == 0 && slice == 0 {
            start = 2;
            if independent {
                next_addresses(&mut input, &mut address);
            }
        }
        let lane_len = self.lane_length as usize;
        let lane_base = lane as usize * lane_len;
        for i in start..self.segment_length {
            // Column of this block in its lane; the previous block wraps to the lane's last.
            let col = (slice * self.segment_length + i) as usize;
            let curr = lane_base + col;
            let prev = lane_base + (col + lane_len - 1) % lane_len;
            let pseudo = if independent {
                if (i as usize).is_multiple_of(ADDRESSES_IN_BLOCK) {
                    next_addresses(&mut input, &mut address);
                }
                address[i as usize % ADDRESSES_IN_BLOCK]
            } else {
                self.memory[prev][0]
            };
            let ref_lane = if pass == 0 && slice == 0 {
                lane
            } else {
                ((pseudo >> 32) % u64::from(self.lanes)) as u32
            };
            let ref_index = self.index_alpha(pass, slice, i, pseudo as u32, ref_lane == lane);
            let r = ref_lane as usize * lane_len + ref_index as usize;
            let prev_block = self.memory[prev];
            let ref_block = self.memory[r];
            fill_block(&prev_block, &ref_block, &mut self.memory[curr], pass != 0);
        }
    }
}

/// Argon2 of `password` with `salt`, optional `secret` (`K`) and associated data (`X`), filling
/// `out` (the tag, at least 4 bytes). The memory is wiped before returning.
pub fn argon2(
    variant: Argon2Variant,
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<(), Argon2Error> {
    params.validate()?;
    if salt.len() < 8 {
        return Err(Argon2Error::SaltTooShort);
    }
    if out.len() < 4 {
        return Err(Argon2Error::OutputTooShort);
    }
    let lanes = params.p;
    let segment_length = params.m_kib / (lanes * SYNC_POINTS);
    let lane_length = segment_length * SYNC_POINTS;
    let blocks = (lane_length * lanes) as usize;

    // H0 (RFC 9106 §3.2).
    let le = |x: usize| (x as u32).to_le_bytes();
    let mut h0 = [0u8; 72];
    blake2b_into(
        &[
            &lanes.to_le_bytes(),
            &le(out.len()),
            &params.m_kib.to_le_bytes(),
            &params.t.to_le_bytes(),
            &ARGON2_VERSION.to_le_bytes(),
            &(variant as u32).to_le_bytes(),
            &le(password.len()),
            password,
            &le(salt.len()),
            salt,
            &le(secret.len()),
            secret,
            &le(ad.len()),
            ad,
        ],
        &mut h0[..64],
    );

    let mut inst = Instance {
        memory: vec![[0u64; QWORDS]; blocks],
        lanes,
        lane_length,
        segment_length,
        passes: params.t,
        variant,
    };
    let mut bytes = [0u8; 1024];
    for l in 0..lanes {
        for j in 0..2u32 {
            h_prime(&[&h0[..64], &j.to_le_bytes(), &l.to_le_bytes()], &mut bytes);
            inst.memory[(l * lane_length + j) as usize] = block_from_bytes(&bytes);
        }
    }
    crate::zeroize_bytes(&mut h0);

    for pass in 0..params.t {
        for slice in 0..SYNC_POINTS {
            for lane in 0..lanes {
                inst.fill_segment(pass, lane, slice);
            }
        }
    }

    let mut c = inst.memory[(lane_length - 1) as usize];
    for l in 1..lanes {
        let last = &inst.memory[(l * lane_length + lane_length - 1) as usize];
        for k in 0..QWORDS {
            c[k] ^= last[k];
        }
    }
    for (k, w) in c.iter().enumerate() {
        bytes[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    h_prime(&[&bytes], out);
    crate::zeroize_bytes(&mut bytes);
    for b in inst.memory.iter_mut() {
        b.fill(0);
    }
    core::hint::black_box(&mut inst.memory);
    c.fill(0);
    core::hint::black_box(&mut c);
    Ok(())
}

/// Argon2id (RFC 9106) of `password` and `salt` with no secret or associated data, `N` bytes long.
pub fn argon2id<const N: usize>(
    params: Argon2Params,
    password: &[u8],
    salt: &[u8],
) -> Result<[u8; N], Argon2Error> {
    let mut out = [0u8; N];
    argon2(
        Argon2Variant::Id,
        params,
        password,
        salt,
        &[],
        &[],
        &mut out,
    )?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// RFC 9106 §5: m = 32 KiB, t = 3, p = 4, P = 32 x 0x01, S = 16 x 0x02, K = 8 x 0x03,
    /// X = 12 x 0x04, 32-byte tag.
    fn rfc_vector(variant: Argon2Variant) -> String {
        let mut out = [0u8; 32];
        argon2(
            variant,
            Argon2Params {
                m_kib: 32,
                t: 3,
                p: 4,
            },
            &[1; 32],
            &[2; 16],
            &[3; 8],
            &[4; 12],
            &mut out,
        )
        .unwrap();
        hex(&out)
    }

    #[test]
    fn rfc9106_argon2d_vector() {
        assert_eq!(
            rfc_vector(Argon2Variant::D),
            "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"
        );
    }

    #[test]
    fn rfc9106_argon2i_vector() {
        assert_eq!(
            rfc_vector(Argon2Variant::I),
            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"
        );
    }

    #[test]
    fn rfc9106_argon2id_vector() {
        assert_eq!(
            rfc_vector(Argon2Variant::Id),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn long_tags_use_the_variable_length_hash() {
        // A 100-byte tag exercises H' past 64 bytes; it must start differently from a 32-byte tag
        // (the length is hashed into H0) and be stable.
        let p = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let mut long = [0u8; 100];
        argon2(
            Argon2Variant::Id,
            p,
            b"pw",
            b"saltsalt",
            &[],
            &[],
            &mut long,
        )
        .unwrap();
        let short: [u8; 32] = argon2id(p, b"pw", b"saltsalt").unwrap();
        assert_ne!(&long[..32], &short[..]);
        let mut again = [0u8; 100];
        argon2(
            Argon2Variant::Id,
            p,
            b"pw",
            b"saltsalt",
            &[],
            &[],
            &mut again,
        )
        .unwrap();
        assert_eq!(long, again);
    }

    #[test]
    fn refuses_out_of_range_parameters() {
        let ok = Argon2Params {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        assert!(argon2id::<32>(ok, b"pw", b"12345678").is_ok());
        assert_eq!(
            argon2id::<32>(ok, b"pw", b"1234567").err(),
            Some(Argon2Error::SaltTooShort)
        );
        assert_eq!(
            argon2id::<32>(Argon2Params { t: 0, ..ok }, b"pw", b"12345678").err(),
            Some(Argon2Error::Passes)
        );
        assert_eq!(
            argon2id::<32>(Argon2Params { p: 0, ..ok }, b"pw", b"12345678").err(),
            Some(Argon2Error::Lanes)
        );
        assert_eq!(
            argon2id::<32>(
                Argon2Params {
                    m_kib: 15,
                    p: 2,
                    t: 1
                },
                b"pw",
                b"12345678"
            )
            .err(),
            Some(Argon2Error::Memory)
        );
        assert_eq!(
            argon2id::<3>(ok, b"pw", b"12345678").err(),
            Some(Argon2Error::OutputTooShort)
        );
    }
}
