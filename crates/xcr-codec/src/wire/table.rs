// SPDX-License-Identifier: Apache-2.0

//! `wire_table!`: one line per message, from which the encoder, decoder and size are generated.
//!
//! ```text
//! wire_table! {
//!     NodeRpcRequest, delegates(encode_request, decode_request, request_size_hint);
//!     1 => GetStatus,
//!     3 => GetPocket { address: Addr },
//!     5 => Error(message: Str(65_535)),
//!     120..=123 => [RegisterGuardianKey, GetGuardianKey] via crate::rpc_family_guardian,
//! }
//! ```
//!
//! Each line is `tag => Variant { field: codec, ... }`, with fields in wire order. The codecs
//! are in [`crate::wire`] and `xcr_contracts::wire`. A message is its tag byte followed by its fields, and a decode must
//! consume the input exactly.
//!
//! A message whose layout does not fit a list of fields is written by hand in its own module
//! and named with `via`; that module provides the three `delegates` functions.
//!
//! The macro expands, in the calling module, to:
//! - `size_hint(&T) -> usize`, the exact encoded length for table messages;
//! - `encode_into(&T, &mut Vec<u8>)`;
//! - `decode(&[u8]) -> Option<T>`;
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
            [$($n)* [$tag $v ({ $($f),* }) $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant(binding: codec, ...),
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident ( $($f:ident : $codec:expr),* $(,)? ), $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d
            [$($n)* [$tag $v (( $($f),* )) $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)* [$tag $v ()]] [$($c)*] $($rest)*);
    };
    // tags => [Variant, ...] via module,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tags:pat => [$($v:ident),+ $(,)?] via $path:path, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)*] [$($c)* [($tags) ($path) $($v)+]] $($rest)*);
    };

    (@collect $ty:ident ($enc:ident $dec:ident $hint:ident)
        [$([$tag:literal $v:ident ($($shape:tt)?) $(($f:ident $codec:expr))*])*]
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

        pub(crate) fn decode(bytes: &[u8]) -> Option<$ty> {
            let &tag = bytes.first()?;
            let mut pos = 1usize;
            match tag {
                $($tag => {
                    $(let $f = $crate::wire::Codec::take(&$codec, bytes, &mut pos)?;)*
                    (pos == bytes.len()).then_some($ty::$v $($shape)?)
                })*
                $($ctags => {
                    use $cpath as delegate;
                    delegate::$dec(tag, bytes)
                })*
                _ => None,
            }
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
                $(let $f = $crate::wire::Codec::sample(&$codec, &mut s);)*
                all.push($ty::$v $($shape)?);
            })*
            all
        }
    };
}
