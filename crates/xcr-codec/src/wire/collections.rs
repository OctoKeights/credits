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

//! Codecs built from other codecs: optional fields, counted lists and tuples.

use super::{Codec, SampleMode, Sampler, U8, U16, U32};

/// An optional field: a byte that must be 1 or 0, then the value when it is 1.
pub struct Opt<C>(pub C);
impl<T, C: Codec<T>> Codec<Option<T>> for Opt<C> {
    fn put(&self, value: &Option<T>, out: &mut Vec<u8>) {
        match value {
            Some(v) => {
                out.push(1);
                self.0.put(v, out);
            }
            None => out.push(0),
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Option<T>> {
        match U8.take(bytes, pos)? {
            0 => Some(None),
            1 => self.0.take(bytes, pos).map(Some),
            _ => None,
        }
    }
    fn len(&self, value: &Option<T>) -> usize {
        1 + value.as_ref().map_or(0, |v| self.0.len(v))
    }
    fn sample(&self, s: &mut Sampler) -> Option<T> {
        match s.mode {
            SampleMode::Smallest => None,
            _ => Some(self.0.sample(s)),
        }
    }
}

macro_rules! list_codec {
    ($(#[$doc:meta])* $name:ident, $count:ident) => {
        $(#[$doc])*
        pub struct $name<C>(pub std::ops::RangeInclusive<usize>, pub C);
        impl<T, C: Codec<T>> Codec<Vec<T>> for $name<C> {
            fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
                $count.put(&(value.len() as _), out);
                for item in value {
                    self.1.put(item, out);
                }
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
                let count = $count.take(bytes, pos)? as usize;
                // Every item takes at least one byte, so a count larger than the bytes that
                // are left cannot be honest: it is refused before anything is allocated.
                if !self.0.contains(&count) || count > bytes.len().saturating_sub(*pos) {
                    return None;
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.1.take(bytes, pos)?);
                }
                Some(items)
            }
            fn len(&self, value: &Vec<T>) -> usize {
                $count.len(&0) + value.iter().map(|v| self.1.len(v)).sum::<usize>()
            }
            fn sample(&self, s: &mut Sampler) -> Vec<T> {
                let count = s.count(*self.0.start(), *self.0.end());
                (0..count).map(|_| self.1.sample(s)).collect()
            }
        }
    };
}

list_codec!(
    /// A list with a one-byte count that must fall in the given range.
    List8,
    U8
);
list_codec!(
    /// A list with a `u16` count that must fall in the given range.
    List16,
    U16
);
list_codec!(
    /// A list with a `u32` count that must fall in the given range.
    List32,
    U32
);

/// A list with a `u32` count in the given range in which no item may appear twice.
pub struct Unique32<C>(pub std::ops::RangeInclusive<usize>, pub C);
impl<T: PartialEq, C: Codec<T>> Codec<Vec<T>> for Unique32<C> {
    fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
        U32.put(&(value.len() as u32), out);
        for item in value {
            self.1.put(item, out);
        }
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
        let count = U32.take(bytes, pos)? as usize;
        if !self.0.contains(&count) || count > bytes.len().saturating_sub(*pos) {
            return None;
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let item = self.1.take(bytes, pos)?;
            if items.contains(&item) {
                return None;
            }
            items.push(item);
        }
        Some(items)
    }
    fn len(&self, value: &Vec<T>) -> usize {
        4 + value.iter().map(|v| self.1.len(v)).sum::<usize>()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<T> {
        let count = s.count(*self.0.start(), *self.0.end());
        let mut items = Vec::with_capacity(count);
        while items.len() < count {
            let item = self.1.sample(s);
            if !items.contains(&item) {
                items.push(item);
            }
        }
        items
    }
}

macro_rules! tuple_codec {
    ($($c:ident $t:ident $i:tt),+) => {
        impl<$($t, $c: Codec<$t>),+> Codec<($($t,)+)> for ($($c,)+) {
            fn put(&self, value: &($($t,)+), out: &mut Vec<u8>) {
                $(self.$i.put(&value.$i, out);)+
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<($($t,)+)> {
                Some(($(self.$i.take(bytes, pos)?,)+))
            }
            fn len(&self, value: &($($t,)+)) -> usize {
                0 $(+ self.$i.len(&value.$i))+
            }
            fn sample(&self, s: &mut Sampler) -> ($($t,)+) {
                ($(self.$i.sample(s),)+)
            }
        }
    };
}

tuple_codec!(C0 T0 0, C1 T1 1);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7);
tuple_codec!(C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7, C8 T8 8);
tuple_codec!(
    C0 T0 0, C1 T1 1, C2 T2 2, C3 T3 3, C4 T4 4, C5 T5 5, C6 T6 6, C7 T7 7, C8 T8 8, C9 T9 9
);
