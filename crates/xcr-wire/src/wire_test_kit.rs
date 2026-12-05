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

#![cfg_attr(not(test), allow(dead_code))]

//! Shared by the wire-format tests of RPC and P2P messages, and by the robustness tests that
//! feed every decoder of bytes from the network hostile input.

use std::panic::{AssertUnwindSafe, catch_unwind};

/// Corrupted copies of `bytes`: truncations, one extra byte, and single-byte changes. Short
/// messages are probed at every position; long ones at their start, their end and evenly
/// spaced positions between, so a multi-megabyte sample stays quick.
pub(crate) fn mutations(bytes: &[u8]) -> Vec<Vec<u8>> {
    let len = bytes.len();
    let (head, spread, values): (usize, usize, &[u8]) = if len <= 8 * 1024 {
        (400, 200, &[0, 1, 2, 0x7f, 0xff])
    } else if len <= 256 * 1024 {
        (96, 48, &[0, 0xff])
    } else {
        (24, 12, &[0xff])
    };
    let mut positions: Vec<usize> = (0..len.min(head)).collect();
    positions.extend((head..len).step_by((len / spread).max(1)));
    positions.extend(len.saturating_sub(12)..len);
    let mut out = Vec::new();
    for &i in &positions {
        out.push(bytes[..i].to_vec());
        for &value in values
            .iter()
            .chain(&[bytes[i] ^ 0x80, bytes[i].wrapping_add(1)])
        {
            if value != bytes[i] {
                let mut m = bytes.to_vec();
                m[i] = value;
                out.push(m);
            }
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    out.push(longer);
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A small deterministic generator (xorshift64*), so a failing input can be found again.
pub(crate) struct XorShift(u64);

impl XorShift {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number in `0..n`, or 0 when `n` is 0.
    pub(crate) fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    /// Random bytes, `min` plus up to `spread - 1` of them.
    pub(crate) fn bytes_between(&mut self, min: usize, spread: usize) -> Vec<u8> {
        let n = min + self.below(spread);
        self.bytes(n)
    }
}

/// Values that make a length or count field claim far more than any message holds.
const HUGE_U32: [u32; 5] = [u32::MAX, 0x8000_0000, 0x7fff_ffff, 0x0100_0000, 0x0001_0000];
const HUGE_U64: [u64; 3] = [u64::MAX, 1 << 63, 1 << 32];

/// `rounds` hostile variants of the valid encoding `valid`: cut short, bytes changed, a 2, 4
/// or 8-byte field set to a huge value, a run of bytes removed, random bytes inserted or
/// appended, and the whole thing replaced by random bytes behind the same first byte. They
/// are made one at a time, so a multi-megabyte sample is never held more than twice.
pub(crate) fn hostile_variants<'a>(
    rng: &mut XorShift,
    valid: &'a [u8],
    rounds: usize,
) -> impl Iterator<Item = Vec<u8>> + use<'a> {
    let mut rng = XorShift::new(rng.next());
    (0..rounds).map(move |_| hostile_variant(&mut rng, valid))
}

fn hostile_variant(rng: &mut XorShift, valid: &[u8]) -> Vec<u8> {
    let mut m = valid.to_vec();
    let len = m.len();
    match rng.below(9) {
        0 => m.truncate(rng.below(len + 1)),
        1 => {
            for _ in 0..=rng.below(4) {
                if len > 0 {
                    let i = rng.below(len);
                    m[i] = rng.next() as u8;
                }
            }
        }
        2 if len >= 2 => {
            let i = rng.below(len - 1);
            let v = if rng.below(2) == 0 {
                u16::MAX
            } else {
                rng.next() as u16
            };
            m[i..i + 2].copy_from_slice(&v.to_le_bytes());
        }
        3 if len >= 4 => {
            let i = rng.below(len - 3);
            let v = HUGE_U32[rng.below(HUGE_U32.len())];
            m[i..i + 4].copy_from_slice(&v.to_le_bytes());
        }
        4 if len >= 8 => {
            let i = rng.below(len - 7);
            let v = HUGE_U64[rng.below(HUGE_U64.len())];
            m[i..i + 8].copy_from_slice(&v.to_le_bytes());
        }
        5 if len > 0 => {
            let i = rng.below(len);
            let n = 1 + rng.below((len - i).min(64));
            m.drain(i..i + n);
        }
        6 => {
            let i = rng.below(len + 1);
            let extra = rng.bytes_between(1, 64);
            m.splice(i..i, extra);
        }
        7 => {
            let extra = rng.bytes_between(1, 64);
            m.extend_from_slice(&extra);
        }
        _ => {
            let first = m.first().copied();
            m = rng.bytes_between(0, len.clamp(64, 4_096) + 1);
            if let (Some(b), Some(slot)) = (first, m.first_mut()) {
                *slot = b;
            }
        }
    }
    m
}

/// Every placement of a huge length or count in `valid`: each 2, 4 and 8-byte window set to
/// the largest values. Long encodings are probed at their start and at spread positions; the
/// copies are made one at a time.
pub(crate) fn length_bombs(valid: &[u8]) -> impl Iterator<Item = Vec<u8>> {
    let len = valid.len();
    let (head, spread) = if len <= 256 * 1024 {
        (256, 128)
    } else {
        (64, 16)
    };
    let positions = (0..len.min(head)).chain((head..len).step_by((len / spread).max(1)));
    const BOMBS: [&[u8]; 4] = [&[0xff; 2], &[0xff; 4], &[0, 0, 0, 1], &[0xff; 8]];
    positions
        .flat_map(|i| BOMBS.iter().map(move |bomb| (i, *bomb)))
        .filter(move |(i, bomb)| i + bomb.len() <= len)
        .map(move |(i, bomb)| {
            let mut m = valid.to_vec();
            m[i..i + bomb.len()].copy_from_slice(bomb);
            m
        })
}

/// Feeds every input to `decode` and fails, naming the shortest offending input, if any of
/// them panics. Returns how many inputs were tried.
pub(crate) fn assert_never_panics<T>(
    what: &str,
    inputs: impl IntoIterator<Item = Vec<u8>>,
    decode: impl Fn(&[u8]) -> T,
) -> usize {
    let mut tried = 0usize;
    let mut worst: Option<Vec<u8>> = None;
    let mut panics = 0usize;
    for input in inputs {
        tried += 1;
        if catch_unwind(AssertUnwindSafe(|| drop(decode(&input)))).is_err() {
            panics += 1;
            if worst.as_ref().is_none_or(|w| input.len() < w.len()) {
                worst = Some(input);
            }
        }
    }
    if let Some(input) = worst {
        panic!(
            "{what}: {panics} of {tried} inputs panicked; shortest ({} bytes): {}",
            input.len(),
            hex(&input)
        );
    }
    tried
}

/// The harness itself: a decoder that indexes past the end of its input is caught and named.
#[test]
#[should_panic(expected = "inputs panicked")]
fn the_harness_reports_a_decoder_that_panics() {
    let mut rng = XorShift::new(1);
    let valid = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let inputs = hostile_variants(&mut rng, &valid, 200).chain(length_bombs(&valid));
    assert_never_panics("indexing decoder", inputs, |b| b[7]);
}
