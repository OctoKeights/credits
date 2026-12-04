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

//! Every field codec, nested the way messages nest them, and the text decoders, fed hostile
//! input: random bytes, cut short, changed, and with every length or count field set to a
//! huge value. A decode returns `None` or a value; it never panics, and a huge count is
//! refused before anything is allocated for it.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_codec::base64url::{b64url_decode, b64url_encode};
use xcr_codec::hex::{hex_decode, hex_decode_array};
use xcr_codec::wire::{
    Bytes, Bytes16, Codec, ExactBytes, Flag, Flag01, I64, List8, List16, List32, NonEmptyBytes,
    Opt, Raw, SampleMode, Str, U8, U16, U32, U64, U128, Unique32,
};

mod table {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Msg {
        Empty,
        Ints {
            a: u8,
            b: u16,
            c: u32,
            d: u64,
            e: i64,
            f: u128,
        },
        Flags {
            loose: bool,
            strict: bool,
        },
        Blobs {
            raw: [u8; 32],
            bytes: Vec<u8>,
            non_empty: Vec<u8>,
            exact: Vec<u8>,
            short: Vec<u8>,
            text: String,
        },
        Lists {
            small: Vec<u8>,
            words: Vec<u16>,
            nested: Vec<Vec<Vec<u8>>>,
            unique: Vec<[u8; 4]>,
            pairs: Vec<(u32, Option<String>)>,
        },
        Ruled {
            page: u32,
            total: u32,
        },
    }

    xcr_codec::wire_table! {
        Msg, delegates(unused_encode, unused_decode, unused_hint);
        1 => Empty,
        2 => Ints { a: U8, b: U16, c: U32, d: U64, e: I64, f: U128 },
        3 => Flags { loose: Flag, strict: Flag01 },
        4 => Blobs {
            raw: Raw,
            bytes: Bytes(4_096),
            non_empty: NonEmptyBytes(64),
            exact: ExactBytes(48),
            short: Bytes16(70_000),
            text: Str(512),
        },
        5 => Lists {
            small: List8(0..=200, U8),
            words: List16(1..=4_000, U16),
            nested: List32(0..=64, List32(0..=64, Bytes(64))),
            unique: Unique32(0..=1_000, Raw),
            pairs: List32(0..=300, (U32, Opt(Str(64)))),
        },
        6 => Ruled { page: U32, total: U32 } if page < total,
    }

    pub(crate) fn decode_message(bytes: &[u8]) -> Option<Msg> {
        decode(bytes)
    }

    pub(crate) fn encode_message(msg: &Msg) -> Vec<u8> {
        let mut out = Vec::new();
        encode_into(msg, &mut out);
        assert_eq!(out.len(), size_hint(msg));
        out
    }

    pub(crate) fn all_samples() -> Vec<Msg> {
        [
            SampleMode::Smallest,
            SampleMode::Typical,
            SampleMode::Largest,
        ]
        .into_iter()
        .flat_map(samples)
        .collect()
    }

    #[allow(dead_code)]
    fn unused_encode(_: &Msg, _: &mut Vec<u8>) {}
    #[allow(dead_code)]
    fn unused_decode(_: u8, _: &[u8]) -> Option<Msg> {
        None
    }
    #[allow(dead_code)]
    fn unused_hint(_: &Msg) -> usize {
        0
    }
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn never_panics<T>(what: &str, input: &[u8], decode: impl FnOnce(&[u8]) -> T) {
    let shown: String = input.iter().take(256).map(|b| format!("{b:02x}")).collect();
    assert!(
        catch_unwind(AssertUnwindSafe(|| drop(decode(input)))).is_ok(),
        "{what} panicked on {} bytes starting {shown}",
        input.len()
    );
}

#[test]
fn hostile_table_messages_never_panic() {
    let mut rng = XorShift(0x434f_4445_4301);
    let samples = table::all_samples();
    assert_eq!(samples.len(), 18);
    for sample in &samples {
        let valid = table::encode_message(sample);
        assert_eq!(table::decode_message(&valid).as_ref(), Some(sample));
        let len = valid.len();
        let rounds = if len > 65_536 { 40 } else { 3_000 };
        for _ in 0..rounds {
            let mut m = valid.clone();
            match rng.below(5) {
                0 => m.truncate(rng.below(len + 1)),
                1 => {
                    for _ in 0..=rng.below(4) {
                        let i = rng.below(len);
                        m[i] = rng.next() as u8;
                    }
                }
                2 => {
                    let n = rng.below(len.min(4_096));
                    m = rng.bytes(n);
                    if let Some(first) = m.first_mut() {
                        *first = valid[0];
                    }
                }
                3 => {
                    let i = rng.below(len + 1);
                    let n = 1 + rng.below(16);
                    let extra = rng.bytes(n);
                    m.splice(i..i, extra);
                }
                _ => {
                    let i = rng.below(len);
                    m.drain(i..(i + 1 + rng.below(16)).min(len));
                }
            }
            never_panics("table message", &m, table::decode_message);
        }
        // Every 2 and 4-byte window set to all ones: a huge length or count wherever one is.
        let step = (len / 512).max(1);
        for i in (0..len).step_by(step) {
            for width in [2, 4] {
                if i + width <= len {
                    let mut m = valid.clone();
                    m[i..i + width].fill(0xff);
                    never_panics("length bomb", &m, table::decode_message);
                }
            }
        }
    }
}

/// A count as large as the bytes that are left is still refused before allocating when it
/// is past the list's maximum, and a count that fits the maximum but not the bytes left is
/// refused too.
#[test]
fn huge_counts_are_refused_before_allocating() {
    let mut bytes = vec![5u8];
    bytes.extend_from_slice(&[0, 0]); // small
    bytes.extend_from_slice(&[0xff, 0xff]); // words: 65,535 > 4,000
    assert_eq!(table::decode_message(&bytes), None);

    // nested: one billion outer items claimed, eight bytes follow.
    let mut bytes = vec![5u8, 0, 1, 0, 0];
    bytes.extend_from_slice(&1_000_000_000u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 8]);
    assert_eq!(table::decode_message(&bytes), None);

    // A list with no maximum of its own: four billion items claimed, eight bytes follow. The
    // count is refused because it cannot fit in what is left, before `with_capacity` runs.
    let mut bytes = u32::MAX.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0; 8]);
    assert_eq!(List32(0..=usize::MAX, U64).take(&bytes, &mut 0), None);
    assert_eq!(Unique32(0..=usize::MAX, U64).take(&bytes, &mut 0), None);
    let mut bytes = u16::MAX.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0; 8]);
    assert_eq!(List16(0..=usize::MAX, U64).take(&bytes, &mut 0), None);
    assert_eq!(
        Bytes(usize::MAX).take(&[0xff, 0xff, 0xff, 0xff, 1], &mut 0),
        None
    );
    assert_eq!(
        Str(usize::MAX).take(&[0xff, 0xff, 0xff, 0xff, 1], &mut 0),
        None
    );

    // A read that starts at or past the end, wherever that is, is refused.
    for pos in [32usize, 33, usize::MAX - 1, usize::MAX] {
        let mut p = pos;
        assert_eq!(Codec::<[u8; 32]>::take(&Raw, &[0u8; 32], &mut p), None);
        let mut p = pos;
        assert_eq!(List32(0..=10, U8).take(&[0u8; 32], &mut p), None);
        let mut p = pos;
        assert_eq!(Bytes(10).take(&[0u8; 32], &mut p), None);
    }
}

#[test]
fn hostile_text_never_panics() {
    let mut rng = XorShift(0x5445_5854_0002);
    const ALPHABET: &[u8] = b"ABCxyz019-_ =+/\n\tabcdefABCDEF0123456789";
    for _ in 0..60_000 {
        let n = rng.below(130);
        let text: String = (0..n)
            .map(|_| {
                let r = rng.next();
                if r.is_multiple_of(16) {
                    char::from_u32((r >> 8) as u32 % 0x11_0000).unwrap_or('\u{fffd}')
                } else {
                    char::from(ALPHABET[(r >> 8) as usize % ALPHABET.len()])
                }
            })
            .collect();
        never_panics("text decoders", text.as_bytes(), |_| {
            let _ = b64url_decode(&text);
            let _ = hex_decode(&text);
            let _ = hex_decode_array::<32>(&text);
            let _ = hex_decode_array::<0>(&text);
        });
    }
    for n in 0..200 {
        let bytes = rng.bytes(n);
        assert_eq!(b64url_decode(&b64url_encode(&bytes)), Some(bytes));
    }
}
