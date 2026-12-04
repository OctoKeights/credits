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

//! `wire_table!`: one line per message, from which the encoder, decoder and size are generated.
//!
//! ```text
//! wire_table! {
//!     NodeRpcRequest, delegates(encode_request, decode_request, request_size_hint);
//!     1 => GetStatus,
//!     3 => GetPocket { address: Addr },
//!     5 => Error(message: Str(65_535)),
//!     9 => Page { page: U32, total_pages: U32 } if page < total_pages,
//!     120..=123 => [RegisterGuardianKey, GetGuardianKey] via crate::rpc_family_guardian,
//! }
//! ```
//!
//! Each line is `tag => Variant { field: codec, ... }`, with fields in wire order. The codecs
//! are in [`crate::wire`] and `xcr_contracts::wire`. A message is its tag byte followed by its
//! fields, and a decode must consume the input exactly. A line may end with `if condition`, a
//! rule that ties fields together: a message that breaks it is refused.
//!
//! A message whose layout does not fit a list of fields is written by hand in its own module
//! and named with `via`; that module provides the three `delegates` functions.
//!
//! The macro expands, in the calling module, to:
//! - `size_hint(&T) -> usize`, the exact encoded length for table messages;
//! - `encode_into(&T, &mut Vec<u8>)`;
//! - `decode(&[u8]) -> Option<T>`, which must consume the input exactly;
//! - `decode_from(&[u8], &mut usize) -> Option<T>`, which reads one message and moves on;
//! - `TAGS`, each table message's tag and name;
//! - `samples(mode)`, one generated value of every table message.

#[macro_export]
macro_rules! wire_table {
    (
        $ty:ident, delegates($enc:ident, $dec:ident, $hint:ident);
        $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty ($enc $dec $hint) [] [] $($rest)*);
    };

    // tag => Variant { field: codec, ... },
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident { $($f:ident : $codec:expr),* $(,)? }, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d
            [$($n)* [$tag $v ({ $($f),* }) (true) $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant { field: codec, ... } if condition,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident { $($f:ident : $codec:expr),* $(,)? } if $rule:expr, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d
            [$($n)* [$tag $v ({ $($f),* }) ($rule) $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant(binding: codec, ...),
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident ( $($f:ident : $codec:expr),* $(,)? ), $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d
            [$($n)* [$tag $v (( $($f),* )) (true) $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)* [$tag $v () (true)]] [$($c)*] $($rest)*);
    };
    // tags => [Variant, ...] via module,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tags:pat => [$($v:ident),+ $(,)?] via $path:path, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)*] [$($c)* [($tags) ($path) $($v)+]] $($rest)*);
    };

    (@collect $ty:ident ($enc:ident $dec:ident $hint:ident)
        [$([$tag:literal $v:ident ($($shape:tt)?) ($rule:expr) $(($f:ident $codec:expr))*])*]
        [$([($ctags:pat) ($cpath:path) $($cv:ident)+])*]
    ) => {
        /// Encoded length. Exact for table messages; hand-written modules give their own.
        pub(crate) fn size_hint(message: &$ty) -> usize {
            match message {
                $($ty::$v $($shape)? => 1 $(+ $crate::wire::Codec::len(&$codec, $f))*,)*
                $($($ty::$cv { .. })|+ => {
                    use $cpath as delegate;
                    delegate::$hint(message)
                })*
            }
        }

        pub(crate) fn encode_into(message: &$ty, out: &mut Vec<u8>) {
            out.reserve(size_hint(message));
            match message {
                $($ty::$v $($shape)? => {
                    out.push($tag);
                    $($crate::wire::Codec::put(&$codec, $f, out);)*
                })*
                $($($ty::$cv { .. })|+ => {
                    use $cpath as delegate;
                    delegate::$enc(message, out)
                })*
            }
        }

        /// Reads one message starting at `pos` and moves `pos` past it. A hand-written
        /// message takes everything that is left.
        #[allow(dead_code)]
        pub(crate) fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<$ty> {
            let start = *pos;
            let &tag = bytes.get(start)?;
            *pos = start + 1;
            match tag {
                $($tag => {
                    $(let $f = $crate::wire::Codec::take(&$codec, bytes, pos)?;)*
                    let allowed: bool = $rule;
                    allowed.then_some($ty::$v $($shape)?)
                })*
                $($ctags => {
                    use $cpath as delegate;
                    let message = delegate::$dec(tag, &bytes[start..])?;
                    *pos = bytes.len();
                    Some(message)
                })*
                _ => None,
            }
        }

        /// Reads a message that must be all of `bytes`.
        pub(crate) fn decode(bytes: &[u8]) -> Option<$ty> {
            let mut pos = 0usize;
            let message = decode_from(bytes, &mut pos)?;
            (pos == bytes.len()).then_some(message)
        }

        /// Tag and name of every table message, in table order.
        #[allow(dead_code)]
        pub(crate) const TAGS: &[(u8, &str)] = &[$(($tag, stringify!($v))),*];

        /// One generated value of every table message, for tests and pinned vectors.
        #[allow(dead_code)]
        pub(crate) fn samples(mode: $crate::wire::SampleMode) -> Vec<$ty> {
            let mut all = Vec::new();
            $({
                #[allow(unused_mut, unused_variables)]
                let mut s = $crate::wire::Sampler::new(u64::from($tag as u8), mode);
                // A line with a rule is sampled again until the rule holds.
                #[allow(clippy::never_loop)]
                all.push(loop {
                    $(let $f = $crate::wire::Codec::sample(&$codec, &mut s);)*
                    let allowed: bool = $rule;
                    if allowed {
                        break $ty::$v $($shape)?;
                    }
                });
            })*
            all
        }
    };
}
