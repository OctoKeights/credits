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

//! `payload_table!`: like [`wire_table!`](crate::wire_table), for records whose tag is kept
//! outside the payload (a stored record's tag is in its frame).
//!
//! ```text
//! payload_table! {
//!     WalRecord;
//!     TAG_SETTLE_CHECK => SettleCheck { check_id: Hash, fee_burned: Amt, pocket_updates: Pockets },
//!     TAG_SPEND_NOTE => LimitedKeySpendNote(note: SpendNote),
//! }
//! ```
//!
//! Each line is `tag => Variant { field: codec, ... }`, with fields in the order they are
//! stored. The tag is a `u8` constant or number. A payload is its fields and nothing else, and
//! a decode must consume it exactly.
//!
//! The macro expands, in the calling module, to:
//! - `size_hint(&T) -> usize`, the exact payload length;
//! - `encode_into(&T, &mut Vec<u8>) -> u8`, which appends the payload and returns the tag;
//! - `decode(tag, &[u8]) -> Option<T>`;
//! - `TAGS`, each record's tag and name;
//! - `samples(mode)`, one generated value of every record.

#[macro_export]
macro_rules! payload_table {
    ($ty:ident; $($rest:tt)*) => {
        $crate::payload_table!(@collect $ty [] $($rest)*);
    };

    // tag => Variant { field: codec, ... },
    (@collect $ty:ident [$($n:tt)*]
        $tag:tt => $v:ident { $($f:ident : $codec:expr),* $(,)? }, $($rest:tt)*
    ) => {
        $crate::payload_table!(@collect $ty
            [$($n)* [$tag $v ({ $($f),* }) $(($f $codec))*]] $($rest)*);
    };
    // tag => Variant(binding: codec, ...),
    (@collect $ty:ident [$($n:tt)*]
        $tag:tt => $v:ident ( $($f:ident : $codec:expr),* $(,)? ), $($rest:tt)*
    ) => {
        $crate::payload_table!(@collect $ty
            [$($n)* [$tag $v (( $($f),* )) $(($f $codec))*]] $($rest)*);
    };

    (@collect $ty:ident
        [$([$tag:tt $v:ident ($($shape:tt)?) $(($f:ident $codec:expr))*])*]
    ) => {
        // Every tag is a `u8` constant. (A misspelt name would otherwise match any tag.)
        $(const _: u8 = $tag;)*

        /// Exact length of the record's payload.
        pub(crate) fn size_hint(record: &$ty) -> usize {
            match record {
                $($ty::$v $($shape)? => 0 $(+ $crate::wire::Codec::len(&$codec, $f))*,)*
            }
        }

        /// Appends the record's payload and returns its tag.
        pub(crate) fn encode_into(record: &$ty, out: &mut Vec<u8>) -> u8 {
            out.reserve(size_hint(record));
            match record {
                $($ty::$v $($shape)? => {
                    $($crate::wire::Codec::put(&$codec, $f, out);)*
                    $tag
                })*
            }
        }

        pub(crate) fn decode(tag: u8, bytes: &[u8]) -> Option<$ty> {
            let mut pos = 0usize;
            match tag {
                $($tag => {
                    $(let $f = $crate::wire::Codec::take(&$codec, bytes, &mut pos)?;)*
                    (pos == bytes.len()).then_some($ty::$v $($shape)?)
                })*
                _ => None,
            }
        }

        /// Tag and name of every record, in table order.
        #[allow(dead_code)]
        pub(crate) const TAGS: &[(u8, &str)] = &[$(($tag, stringify!($v))),*];

        /// One generated value of every record, for tests and pinned vectors.
        #[allow(dead_code)]
        pub(crate) fn samples(mode: $crate::wire::SampleMode) -> Vec<$ty> {
            let mut all = Vec::new();
            $({
                #[allow(unused_mut, unused_variables)]
                let mut s = $crate::wire::Sampler::new(u64::from($tag), mode);
                $(let $f = $crate::wire::Codec::sample(&$codec, &mut s);)*
                all.push($ty::$v $($shape)?);
            })*
            all
        }
    };
}
