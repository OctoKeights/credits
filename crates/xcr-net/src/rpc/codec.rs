// SPDX-License-Identifier: Apache-2.0

//! Field codecs: the small set of byte layouts every RPC message is built from.
//!
//! A codec knows how to write one field, read it back with its bounds checked, and say how many
//! bytes it takes. The message tables (`request_table`, `response_table`) name one codec per
//! field, so a message's encoder, decoder and size all come from the same line and cannot
//! disagree.
//!
//! Integers are little-endian. Variable-length fields carry a length prefix and a hard maximum;
//! a longer field is refused on decode.

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, STEALTH_KEM_CT_BYTES, SignatureScheme,
};
use xcr_types::{Address, Amount, EpochId, Hash32};

/// One field layout for values of type `T`.
pub(crate) trait Codec<T> {
    fn put(&self, value: &T, out: &mut Vec<u8>);
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<T>;
    /// Exact encoded length of `value`.
    fn len(&self, value: &T) -> usize;
    /// A deterministic test value (see [`Sampler`]).
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> T;
}

fn take_n<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let end = pos.checked_add(N)?;
    let arr: [u8; N] = bytes.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(arr)
}

macro_rules! int_codec {
    ($(#[$doc:meta])* $name:ident, $ty:ty) => {
        $(#[$doc])*
        pub(crate) struct $name;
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
            #[cfg(test)]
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

/// A yes/no byte. Written as 1 or 0; any non-zero byte reads as yes.
pub(crate) struct Flag;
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
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> bool {
        s.next() & 1 == 1
    }
}

/// A yes/no byte that must be exactly 1 or 0.
pub(crate) struct Flag01;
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
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> bool {
        s.next() & 1 == 1
    }
}

/// A fixed-size byte array, written as is.
pub(crate) struct Raw;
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
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> [u8; N] {
        let mut a = [0u8; N];
        s.fill(&mut a);
        a
    }
}

/// A 32-byte account address.
pub(crate) struct Addr;
impl Codec<Address> for Addr {
    fn put(&self, value: &Address, out: &mut Vec<u8>) {
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Address> {
        take_n(bytes, pos).map(Address::from_bytes)
    }
    fn len(&self, _: &Address) -> usize {
        32
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Address {
        Address::from_bytes(Raw.sample(s))
    }
}

/// A 32-byte hash or id.
pub(crate) struct Hash;
impl Codec<Hash32> for Hash {
    fn put(&self, value: &Hash32, out: &mut Vec<u8>) {
        out.extend_from_slice(value.as_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Hash32> {
        take_n(bytes, pos).map(Hash32::from_bytes)
    }
    fn len(&self, _: &Hash32) -> usize {
        32
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Hash32 {
        Hash32::from_bytes(Raw.sample(s))
    }
}

/// An amount, as its `u64` bits.
pub(crate) struct Amt;
impl Codec<Amount> for Amt {
    fn put(&self, value: &Amount, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.bits().to_le_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Amount> {
        U64.take(bytes, pos).map(Amount::from_bits)
    }
    fn len(&self, _: &Amount) -> usize {
        8
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Amount {
        Amount::from_bits(s.next())
    }
}

/// An epoch number, as a `u64`.
pub(crate) struct Epoch;
impl Codec<EpochId> for Epoch {
    fn put(&self, value: &EpochId, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.0.to_le_bytes());
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<EpochId> {
        U64.take(bytes, pos).map(EpochId)
    }
    fn len(&self, _: &EpochId) -> usize {
        8
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> EpochId {
        EpochId(s.next())
    }
}

/// A signature scheme byte; an unknown scheme is refused.
pub(crate) struct Scheme;
impl Codec<SignatureScheme> for Scheme {
    fn put(&self, value: &SignatureScheme, out: &mut Vec<u8>) {
        out.push(*value as u8);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<SignatureScheme> {
        SignatureScheme::from_u8(U8.take(bytes, pos)?)
    }
    fn len(&self, _: &SignatureScheme) -> usize {
        1
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> SignatureScheme {
        loop {
            if let Some(scheme) = SignatureScheme::from_u8((s.next() % 8) as u8) {
                return scheme;
            }
        }
    }
}

/// A public key: scheme byte, then the 32-byte key root.
pub(crate) struct Pubkey;
impl Codec<PublicKey> for Pubkey {
    fn put(&self, value: &PublicKey, out: &mut Vec<u8>) {
        Scheme.put(&value.scheme, out);
        Hash.put(&value.merkle_root, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
        let scheme = Scheme.take(bytes, pos)?;
        let merkle_root = Hash.take(bytes, pos)?;
        Some(PublicKey {
            scheme,
            merkle_root,
        })
    }
    fn len(&self, _: &PublicKey) -> usize {
        33
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> PublicKey {
        PublicKey {
            scheme: Scheme.sample(s),
            merkle_root: Hash.sample(s),
        }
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
pub(crate) struct Bytes(pub usize);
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
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, self.0);
        s.bytes(len)
    }
}

/// Like [`Bytes`], and refused when empty.
pub(crate) struct NonEmptyBytes(pub usize);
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
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(1, self.0);
        s.bytes(len)
    }
}

/// Bytes with a `u32` length prefix that must be exactly the given length.
pub(crate) struct ExactBytes(pub usize);
impl Codec<Vec<u8>> for ExactBytes {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(self.0).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(self.0)
            .take(bytes, pos)
            .filter(|v| v.len() == self.0)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        s.bytes(self.0)
    }
}

/// Bytes with a `u16` length prefix, at most the given length.
pub(crate) struct Bytes16(pub usize);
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
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, self.0.min(u16::MAX as usize));
        s.bytes(len)
    }
}

/// UTF-8 text with a `u32` length prefix, at most the given number of bytes.
pub(crate) struct Str(pub usize);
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
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> String {
        let len = s.length(0, self.0);
        s.text(len)
    }
}

/// An account signature: 65 bytes for Schnorr keys, 3,375 or 5,359 bytes for hybrid
/// Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` item 6).
pub(crate) struct Sig;
impl Codec<Vec<u8>> for Sig {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(HYBRID_SIGNATURE_WITH_KEY_BYTES).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = match s.mode {
            SampleMode::Smallest => 0,
            SampleMode::Typical => 65,
            SampleMode::Largest => HYBRID_SIGNATURE_WITH_KEY_BYTES,
        };
        s.bytes(len)
    }
}

/// A stealth output's ML-KEM-768 ciphertext: exactly `STEALTH_KEM_CT_BYTES`.
pub(crate) struct Kem;
impl Codec<Vec<u8>> for Kem {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        ExactBytes(STEALTH_KEM_CT_BYTES).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        ExactBytes(STEALTH_KEM_CT_BYTES).take(bytes, pos)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    #[cfg(test)]
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        s.bytes(STEALTH_KEM_CT_BYTES)
    }
}

/// An optional field: a byte that must be 1 or 0, then the value when it is 1.
pub(crate) struct Opt<C>(pub C);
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
    #[cfg(test)]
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
        pub(crate) struct $name<C>(pub std::ops::RangeInclusive<usize>, pub C);
        impl<T, C: Codec<T>> Codec<Vec<T>> for $name<C> {
            fn put(&self, value: &Vec<T>, out: &mut Vec<u8>) {
                $count.put(&(value.len() as _), out);
                for item in value {
                    self.1.put(item, out);
                }
            }
            fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<T>> {
                let count = $count.take(bytes, pos)? as usize;
                if !self.0.contains(&count) {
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
            #[cfg(test)]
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
            #[cfg(test)]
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

/// How big a sampled message should be.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SampleMode {
    /// Empty text, empty lists, absent optionals.
    Smallest,
    /// Short text and lists.
    Typical,
    /// Every variable-length field at its maximum.
    Largest,
}

/// A deterministic source of test values (SplitMix64), so sampled messages are the same on
/// every run and can be pinned as vectors.
#[cfg(test)]
pub(crate) struct Sampler {
    state: u64,
    pub(crate) mode: SampleMode,
}

#[cfg(test)]
impl Sampler {
    pub(crate) fn new(seed: u64, mode: SampleMode) -> Self {
        Self { state: seed, mode }
    }

    #[allow(clippy::should_implement_trait)]
    pub(crate) fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next() as u8;
        }
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }

    /// Text of exactly `len` bytes; mostly ASCII with some two-byte characters.
    pub(crate) fn text(&mut self, len: usize) -> String {
        let mut out = String::with_capacity(len);
        while out.len() < len {
            let r = self.next();
            if len - out.len() >= 2 && r % 7 == 0 {
                out.push('é');
            } else {
                out.push((b'a' + (r % 26) as u8) as char);
            }
        }
        out
    }

    /// A byte length between `min` and `max` for the current mode.
    pub(crate) fn length(&mut self, min: usize, max: usize) -> usize {
        match self.mode {
            SampleMode::Smallest => min,
            SampleMode::Typical => min.max((1 + self.next() as usize % 24).min(max)),
            SampleMode::Largest => max,
        }
    }

    /// An item count between `min` and `max` for the current mode.
    pub(crate) fn count(&mut self, min: usize, max: usize) -> usize {
        match self.mode {
            SampleMode::Smallest => min,
            SampleMode::Typical => min.max((1 + self.next() as usize % 3).min(max)),
            SampleMode::Largest => max,
        }
    }
}
