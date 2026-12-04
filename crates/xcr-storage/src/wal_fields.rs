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

//! Field layouts that only the write-ahead log uses: its lists, text and byte strings.
//!
//! They differ from the RPC layouts in `xcr_contracts::wire` in two ways the log's bytes
//! depend on. A list of fixed-size items ([`Many`]) has a count of one byte, or five from 255
//! items up. And a length or count too big for its field is written as the largest number
//! the field holds, followed by every item; such a record is refused when read back.

use std::ops::RangeInclusive;

use xcr_contracts::wire::{Addr, Amt, Codec, Hash, SampleMode, Sampler, U8, U16, U32, U64};

use crate::wal_codec::{decode_var_count, encode_var_count, encoded_var_count_len};
use crate::wal_record::MAX_WAL_COLLECTION_ITEMS;

/// No limit of its own: the field's width is the limit.
pub(crate) const ANY: usize = usize::MAX;

/// A codec whose values all take the same number of bytes.
pub(crate) trait Fixed {
    const BYTES: usize;
}

impl Fixed for Addr {
    const BYTES: usize = 32;
}
impl Fixed for Hash {
    const BYTES: usize = 32;
}
impl Fixed for Amt {
    const BYTES: usize = 8;
}
impl Fixed for U64 {
    const BYTES: usize = 8;
}
impl<A: Fixed, B: Fixed> Fixed for (A, B) {
    const BYTES: usize = A::BYTES + B::BYTES;
}
impl<A: Fixed, B: Fixed, C: Fixed> Fixed for (A, B, C) {
    const BYTES: usize = A::BYTES + B::BYTES + C::BYTES;
}

/// A list of fixed-size items, at most [`MAX_WAL_COLLECTION_ITEMS`]. The count is one byte
/// below 255 items; from there on it is the byte 255 and a `u32`. A count is refused if it is
/// written the long way when the short way would do, or if the bytes left cannot hold that
/// many items.
pub(crate) struct Many<C>(pub C);
impl<T, C: Codec<T> + Fixed> Codec<Vec<T>> for Many<C> {
    fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
        encode_var_count(out, value.len());
        for item in value {
            self.0.put(item, out);
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
        let count = decode_var_count(bytes, pos, C::BYTES, MAX_WAL_COLLECTION_ITEMS)?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(self.0.take(bytes, pos)?);
        }
        Some(items)
    }
    fn len(&self, value: &Vec<T>) -> usize {
        encoded_var_count_len(value.len()) + value.len() * C::BYTES
    }
    fn sample(&self, s: &mut Sampler) -> Vec<T> {
        let count = match s.mode {
            SampleMode::Largest => 300,
            _ => s.count(0, 3),
        };
        (0..count).map(|_| self.0.sample(s)).collect()
    }
}

/// Balances a record sets: `(address, new balance)`.
pub(crate) const POCKETS: Many<(Addr, Amt)> = Many((Addr, Amt));
/// Token balances a record sets: `(owner, asset, units)`.
pub(crate) const ASSETS: Many<(Addr, Hash, U64)> = Many((Addr, Hash, U64));

/// How many items to sample for a counted list of at most `max`.
fn sample_count(s: &mut Sampler, max: usize) -> usize {
    match s.mode {
        SampleMode::Largest => max.min(40),
        _ => s.count(0, max),
    }
}

macro_rules! counted_list {
    ($(#[$doc:meta])* $name:ident, $count:ident, $int:ty) => {
        $(#[$doc])*
        pub(crate) struct $name<C>(pub usize, pub C);
        impl<T, C: Codec<T>> Codec<Vec<T>> for $name<C> {
            fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
                $count.put(&<$int>::try_from(value.len()).unwrap_or(<$int>::MAX), out);
                for item in value {
                    self.1.put(item, out);
                }
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
                let count = $count.take(bytes, pos)? as usize;
                if count > self.0 {
                    return None;
                }
                // Every item takes at least a byte, so more cannot be coming than bytes left.
                let mut items = Vec::with_capacity(count.min(bytes.len() - *pos));
                for _ in 0..count {
                    items.push(self.1.take(bytes, pos)?);
                }
                Some(items)
            }
            fn len(&self, value: &Vec<T>) -> usize {
                size_of::<$int>() + value.iter().map(|v| self.1.len(v)).sum::<usize>()
            }
            fn sample(&self, s: &mut Sampler) -> Vec<T> {
                let count = sample_count(s, self.0.min(<$int>::MAX as usize));
                (0..count).map(|_| self.1.sample(s)).collect()
            }
        }
    };
}

counted_list!(
    /// A list with a one-byte count, of at most the given number of items.
    Counted8,
    U8,
    u8
);
counted_list!(
    /// A list with a `u16` count, of at most the given number of items.
    Counted16,
    U16,
    u16
);
counted_list!(
    /// A list with a `u32` count, of at most the given number of items.
    Counted32,
    U32,
    u32
);

/// UTF-8 text with a one-byte length, which must fall in the given range.
pub(crate) struct Text8(pub RangeInclusive<usize>);
impl Codec<String> for Text8 {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        out.push(u8::try_from(value.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        let len = U8.take(bytes, pos)? as usize;
        if !self.0.contains(&len) {
            return None;
        }
        take_text(bytes, pos, len)
    }
    fn len(&self, value: &String) -> usize {
        1 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(*self.0.start(), *self.0.end());
        s.text(len)
    }
}

/// UTF-8 text with a `u16` length, of at most the given number of bytes.
pub(crate) struct Text16(pub usize);
impl Codec<String> for Text16 {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        U16.put(&u16::try_from(value.len()).unwrap_or(u16::MAX), out);
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        let len = U16.take(bytes, pos)? as usize;
        if len > self.0 {
            return None;
        }
        take_text(bytes, pos, len)
    }
    fn len(&self, value: &String) -> usize {
        2 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(0, self.0.min(usize::from(u16::MAX)));
        s.text(len)
    }
}

fn take_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn take_text(bytes: &[u8], pos: &mut usize, len: usize) -> Option<String> {
    let slice = take_slice(bytes, pos, len)?;
    std::str::from_utf8(slice).ok().map(str::to_owned)
}

/// Bytes with a `u16` length, of at most the given length.
pub(crate) struct Blob16(pub usize);
impl Codec<Vec<u8>> for Blob16 {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        U16.put(&u16::try_from(value.len()).unwrap_or(u16::MAX), out);
        out.extend_from_slice(value);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        let len = U16.take(bytes, pos)? as usize;
        if len > self.0 {
            return None;
        }
        take_slice(bytes, pos, len).map(<[u8]>::to_vec)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        2 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, self.0.min(usize::from(u16::MAX)));
        s.bytes(len)
    }
}

/// A byte that may be at most the given value: a status, or a set of flags.
pub(crate) struct AtMost(pub u8);
impl Codec<u8> for AtMost {
    fn put(&self, value: &u8, out: &mut Vec<u8>) {
        out.push(*value);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u8> {
        U8.take(bytes, pos).filter(|v| *v <= self.0)
    }
    fn len(&self, _: &u8) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> u8 {
        (s.next() % (u64::from(self.0) + 1)) as u8
    }
}
