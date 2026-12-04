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

//! Field codecs: the small set of byte layouts that messages and stored records are built from.
//!
//! A codec knows how to write one field, read it back with its bounds checked, and say how many
//! bytes it takes. A [`wire_table!`](crate::wire_table) names one codec per field, so a
//! message's encoder, decoder and size all come from the same line and cannot disagree.
//!
//! Integers are little-endian. Variable-length fields carry a length prefix and a hard maximum;
//! a longer field is refused on decode. Codecs for domain types (addresses, amounts, keys) are
//! in `xcr_contracts::wire`.
//!
//! [`struct_codec!`](crate::struct_codec) builds the codec of a struct from its fields, and
//! [`payload_table!`](crate::payload_table) is the table for records whose tag is stored
//! outside the payload.

mod collections;
mod payload_table;
mod sample;
mod structs;
mod table;

pub use collections::{List8, List16, List32, Opt, Unique32};
pub use sample::{SampleMode, Sampler};

/// One field layout for values of type `T`.
pub trait Codec<T> {
    fn put(&self, value: &T, out: &mut Vec<u8>);
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<T>;
    /// Exact encoded length of `value`.
    fn len(&self, value: &T) -> usize;
    /// A deterministic sample value, for tests and pinned vectors (see [`Sampler`]).
    fn sample(&self, s: &mut Sampler) -> T;
}

/// Reads exactly `N` bytes.
pub fn take_n<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let end = pos.checked_add(N)?;
    let arr: [u8; N] = bytes.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(arr)
}

macro_rules! int_codec {
    ($(#[$doc:meta])* $name:ident, $ty:ty) => {
        $(#[$doc])*
        pub struct $name;
        impl Codec<$ty> for $name {
            fn put(&self, value: &$ty, out: &mut Vec<u8>) {
                out.extend_from_slice(&value.to_le_bytes());
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<$ty> {
                take_n(bytes, pos).map(<$ty>::from_le_bytes)
            }
            fn len(&self, _: &$ty) -> usize {
                size_of::<$ty>()
            }
            fn sample(&self, s: &mut Sampler) -> $ty {
                s.next() as $ty
            }
        }
    };
}

int_codec!(
    /// One byte.
    U8,
    u8
);
int_codec!(
    /// `u16`, little-endian.
    U16,
    u16
);
int_codec!(
    /// `u32`, little-endian.
    U32,
    u32
);
int_codec!(
    /// `u64`, little-endian.
    U64,
    u64
);
int_codec!(
    /// `i64`, little-endian two's complement.
    I64,
    i64
);
int_codec!(
    /// `u128`, little-endian.
    U128,
    u128
);

/// A yes/no byte. Written as 1 or 0; any non-zero byte reads as yes.
pub struct Flag;
impl Codec<bool> for Flag {
    fn put(&self, value: &bool, out: &mut Vec<u8>) {
        out.push(u8::from(*value));
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<bool> {
        U8.take(bytes, pos).map(|b| b != 0)
    }
    fn len(&self, _: &bool) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> bool {
        s.next() & 1 == 1
    }
}

/// A yes/no byte that must be exactly 1 or 0.
pub struct Flag01;
impl Codec<bool> for Flag01 {
    fn put(&self, value: &bool, out: &mut Vec<u8>) {
        out.push(u8::from(*value));
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<bool> {
        match U8.take(bytes, pos)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn len(&self, _: &bool) -> usize {
        1
    }
    fn sample(&self, s: &mut Sampler) -> bool {
        s.next() & 1 == 1
    }
}

/// A fixed-size byte array, written as is.
pub struct Raw;
impl<const N: usize> Codec<[u8; N]> for Raw {
    fn put(&self, value: &[u8; N], out: &mut Vec<u8>) {
        out.extend_from_slice(value);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
        take_n(bytes, pos)
    }
    fn len(&self, _: &[u8; N]) -> usize {
        N
    }
    fn sample(&self, s: &mut Sampler) -> [u8; N] {
        let mut a = [0u8; N];
        s.fill(&mut a);
        a
    }
}

fn put_len32(len: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&(len as u32).to_le_bytes());
}

fn take_len32(bytes: &[u8], pos: &mut usize, max: usize) -> Option<usize> {
    let len = U32.take(bytes, pos)? as usize;
    (len <= max).then_some(len)
}

fn take_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

/// Bytes with a `u32` length prefix, at most the given length.
pub struct Bytes(pub usize);
impl Codec<Vec<u8>> for Bytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        put_len32(value.len(), out);
        out.extend_from_slice(value);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        let len = take_len32(bytes, pos, self.0)?;
        take_slice(bytes, pos, len).map(<[u8]>::to_vec)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, self.0);
        s.bytes(len)
    }
}

/// Like [`Bytes`], and refused when empty.
pub struct NonEmptyBytes(pub usize);
impl Codec<Vec<u8>> for NonEmptyBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(self.0).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(self.0).take(bytes, pos).filter(|v| !v.is_empty())
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(1, self.0);
        s.bytes(len)
    }
}

/// Bytes with a `u32` length prefix that must be exactly the given length.
pub struct ExactBytes(pub usize);
impl Codec<Vec<u8>> for ExactBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(self.0).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(self.0).take(bytes, pos).filter(|v| v.len() == self.0)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        s.bytes(self.0)
    }
}

/// Bytes with a `u16` length prefix, at most the given length.
pub struct Bytes16(pub usize);
impl Codec<Vec<u8>> for Bytes16 {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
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
        let len = s.length(0, self.0.min(u16::MAX as usize));
        s.bytes(len)
    }
}

/// UTF-8 text with a `u32` length prefix, at most the given number of bytes.
pub struct Str(pub usize);
impl Codec<String> for Str {
    fn put(&self, value: &String, out: &mut Vec<u8>) {
        put_len32(value.len(), out);
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<String> {
        let len = take_len32(bytes, pos, self.0)?;
        let slice = take_slice(bytes, pos, len)?;
        std::str::from_utf8(slice).ok().map(str::to_owned)
    }
    fn len(&self, value: &String) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(0, self.0);
        s.text(len)
    }
}
