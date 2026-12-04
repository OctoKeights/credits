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

//! `struct_codec!`: a codec for a struct, from one line per field.
//!
//! ```text
//! struct_codec! {
//!     /// A token definition.
//!     pub(crate) Token for StoredToken {
//!         asset_id: Hash, issuer: Addr, ticker: Text8(1..=12), total_supply: U64, decimals: U8,
//!     }
//! }
//! ```
//!
//! This declares the unit struct `Token` and implements [`Codec<StoredToken>`](super::Codec)
//! for it. Fields are written and read in the order listed, which need not be the order the
//! struct declares them in; every field of the struct must be listed.
//!
//! A struct with a rule its fields must obey together names a check after the fields:
//! `} accept order_is_valid`. A decoded value the check turns down is refused.

#[macro_export]
macro_rules! struct_codec {
    (
        $(#[$doc:meta])*
        $vis:vis $name:ident for $ty:ident { $($f:ident : $codec:expr),+ $(,)? }
        $(accept $check:path)?
    ) => {
        $(#[$doc])*
        $vis struct $name;
        impl $crate::wire::Codec<$ty> for $name {
            fn put(&self, value: &$ty, out: &mut Vec<u8>) {
                $($crate::wire::Codec::put(&$codec, &value.$f, out);)+
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<$ty> {
                $(let $f = $crate::wire::Codec::take(&$codec, bytes, pos)?;)+
                let value = $ty { $($f),+ };
                $(if !$check(&value) {
                    return None;
                })?
                Some(value)
            }
            fn len(&self, value: &$ty) -> usize {
                0 $(+ $crate::wire::Codec::len(&$codec, &value.$f))+
            }
            fn sample(&self, s: &mut $crate::wire::Sampler) -> $ty {
                let make = |s: &mut $crate::wire::Sampler| {
                    $(let $f = $crate::wire::Codec::sample(&$codec, s);)+
                    $ty { $($f),+ }
                };
                $crate::struct_codec!(@sample make s $($check)?)
            }
        }
    };

    (@sample $make:ident $s:ident) => {
        $make($s)
    };
    // Samples are drawn until one passes the check.
    (@sample $make:ident $s:ident $check:path) => {
        loop {
            let value = $make($s);
            if $check(&value) {
                return value;
            }
        }
    };
}
