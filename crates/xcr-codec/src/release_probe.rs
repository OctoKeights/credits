//! Every codec decision, on fixed inputs, before a node release is signed.
//!
//! Field codecs, the three table macros, and both text codecs are called at the boundary where
//! the decision flips: empty, one byte, a full group, and one bad byte.

use crate::base64url::{b64url_decode, b64url_encode};
use crate::hex::{
    hex_decode, hex_decode_array, hex_decode_into, hex_encode, hex_encode_into,
    hex_encode_percent_upper, hex_nibble,
};
use crate::wire::{
    Bytes, Bytes16, Codec, ExactBytes, Flag, Flag01, I64, List16, List32, List8, NonEmptyBytes,
    Opt, Raw, SampleMode, Sampler, Str, U128, U16, U32, U64, U8, Unique32, take_n,
};

fn fail(what: &str) -> Result<(), String> {
    Err(what.to_owned())
}

/// The codec pre-sign report.
pub fn release_probe() -> Result<Vec<String>, String> {
    hex()?;
    base64url()?;
    wire_fields()?;
    messages::check()?;
    records::check()?;
    shapes::check()?;
    Ok(vec![
        "component xcr-codec hex_both_cases odd_refused bad_digit_refused len_mismatch_refused nibble percent b64_0_1_2_3 whitespace_ignored bad_char_refused mod4_eq_1_refused stray_refused take_n".to_owned(),
        "codec.hex lower_upper_mixed empty".to_owned(),
        "codec.b64 canonical stray_low_bits".to_owned(),
        "codec.wire ints flags bytes text lists opt unique sampler tables".to_owned(),
    ])
}

fn hex() -> Result<(), String> {
    if hex_encode(&[]) != "" {
        return fail("hex encode of an empty buffer was not empty");
    }
    let sample = [0x00u8, 0x0f, 0xa5, 0x5a, 0xff, 0x19, 0x80];
    let lower = hex_encode(&sample);
    if lower != "000fa55aff1980" {
        return fail("hex encode was not lowercase");
    }
    if hex_decode(&lower).as_deref() != Some(&sample[..]) {
        return fail("hex decode of lowercase did not round-trip");
    }
    if hex_decode("000FA55AFF1980").as_deref() != Some(&sample[..]) {
        return fail("hex decode of uppercase did not round-trip");
    }
    if hex_decode("000Fa55aFF1980").as_deref() != Some(&sample[..]) {
        return fail("hex decode of mixed case did not round-trip");
    }
    if hex_decode("").as_deref() != Some(&[][..]) {
        return fail("hex decode of an empty string was not empty");
    }
    if hex_decode("0").is_some() || hex_decode("000").is_some() {
        return fail("hex decode accepted an odd length");
    }
    if hex_decode("00zz").is_some() || hex_decode("zz00").is_some() {
        return fail("hex decode accepted a bad digit");
    }
    if hex_decode("0g").is_some() || hex_decode("g0").is_some() {
        return fail("hex decode accepted one bad nibble");
    }

    let mut appended = String::from("x");
    hex_encode_into(&mut appended, &[0xab, 0xcd]);
    if appended != "xabcd" {
        return fail("hex_encode_into did not append lowercase hex");
    }

    let mut two = [0u8; 2];
    if hex_decode_into("abcd", &mut two) != Some(()) || two != [0xab, 0xcd] {
        return fail("hex_decode_into did not write a matching buffer");
    }
    if hex_decode_into("ABCD", &mut two) != Some(()) || two != [0xab, 0xcd] {
        return fail("hex_decode_into refused uppercase");
    }
    if hex_decode_into("ab", &mut two).is_some() || hex_decode_into("abcdef", &mut two).is_some() {
        return fail("hex_decode_into accepted a length mismatch");
    }
    if hex_decode_into("ab", &mut [0u8; 0]).is_some() {
        return fail("hex_decode_into accepted digits for an empty buffer");
    }
    if hex_decode_into("", &mut [0u8; 0]) != Some(()) {
        return fail("hex_decode_into refused an empty string for an empty buffer");
    }
    if hex_decode_into("zz", &mut [0u8; 1]).is_some() {
        return fail("hex_decode_into accepted a bad digit");
    }
    if hex_decode_array::<7>(&lower) != Some(sample)
        || hex_decode_array::<7>("000FA55AFF1980") != Some(sample)
    {
        return fail("hex_decode_array did not round-trip");
    }
    if hex_decode_array::<0>("") != Some([]) || hex_decode_array::<0>("00").is_some() {
        return fail("hex_decode_array took the wrong decision for zero bytes");
    }
    if hex_decode_array::<1>("0").is_some() || hex_decode_array::<1>("0g").is_some() {
        return fail("hex_decode_array accepted an odd length or a bad digit");
    }

    for byte in b'0'..=b'9' {
        if hex_nibble(byte) != Some(byte - b'0') {
            return fail("hex nibble refused a decimal digit");
        }
    }
    for (index, byte) in (b'a'..=b'f').enumerate() {
        if hex_nibble(byte) != Some(10 + index as u8) {
            return fail("hex nibble refused a lowercase digit");
        }
    }
    for (index, byte) in (b'A'..=b'F').enumerate() {
        if hex_nibble(byte) != Some(10 + index as u8) {
            return fail("hex nibble refused an uppercase digit");
        }
    }
    for byte in [0u8, b'/', b':', b'`', b'g', b'@', b'G', b' ', 0xff] {
        if hex_nibble(byte).is_some() {
            return fail("hex nibble accepted a byte that is not a hex digit");
        }
    }

    let mut percent = String::new();
    hex_encode_percent_upper(&mut percent, 0x00);
    hex_encode_percent_upper(&mut percent, 0x0a);
    hex_encode_percent_upper(&mut percent, 0xff);
    if percent != "%00%0A%FF" {
        return fail("percent-encoding was not uppercase hex");
    }
    Ok(())
}

fn base64url() -> Result<(), String> {
    if b64url_encode(&[]) != "" || b64url_decode("").as_deref() != Some(&[][..]) {
        return fail("base64url did not round-trip an empty buffer");
    }
    let zeros: [(&[u8], &str); 3] = [(&[0], "AA"), (&[0, 0], "AAA"), (&[0, 0, 0], "AAAA")];
    for (bytes, text) in zeros {
        if b64url_encode(bytes) != text || b64url_decode(text).as_deref() != Some(bytes) {
            return fail("base64url did not round-trip 0, 1, 2, or 3 zero bytes");
        }
    }
    for len in 1..=3 {
        let data: Vec<u8> = (0..len).map(|i| 0x10 + i as u8).collect();
        let text = b64url_encode(&data);
        if text.contains('=') || text.len() != len + 1 {
            return fail("base64url added padding or the wrong number of characters");
        }
        if b64url_decode(&text).as_deref() != Some(data.as_slice()) {
            return fail("base64url did not round-trip 1, 2, or 3 bytes");
        }
        let wrapped = format!(" \t{text}\r\n");
        if b64url_decode(&wrapped).as_deref() != Some(data.as_slice()) {
            return fail("base64url did not ignore whitespace");
        }
    }
    if b64url_decode(" \t\r\n").as_deref() != Some(&[][..]) {
        return fail("base64url did not ignore a whitespace-only string");
    }
    if b64url_decode("A A").as_deref() != Some(&[0][..])
        || b64url_decode("A\tA").as_deref() != Some(&[0][..])
        || b64url_decode("AAA\n").as_deref() != Some(&[0, 0][..])
    {
        return fail("base64url did not ignore an interior space");
    }
    if b64url_encode(b"Credits") != "Q3JlZGl0cw"
        || b64url_decode("Q3JlZGl0cw").as_deref() != Some(b"Credits".as_slice())
        || b64url_decode("Q3Jl\nZGl0cw").as_deref() != Some(b"Credits".as_slice())
    {
        return fail("base64url did not round-trip the Credits vector");
    }
    if b64url_decode("=").is_some()
        || b64url_decode("+").is_some()
        || b64url_decode("/").is_some()
        || b64url_decode("!").is_some()
        || b64url_decode("Q3JlZGl0cw=").is_some()
    {
        return fail("base64url accepted a character outside the alphabet");
    }
    if b64url_decode("Q").is_some() || b64url_decode("AAAAA").is_some() {
        return fail("base64url accepted a length that is 1 mod 4");
    }
    if b64url_decode("AB").is_some() || b64url_decode("AAB").is_some() {
        return fail("base64url accepted stray low bits");
    }
    if b64url_decode("AA").as_deref() != Some(&[0][..])
        || b64url_decode("AAA").as_deref() != Some(&[0, 0][..])
    {
        return fail("base64url refused a canonical short group");
    }
    Ok(())
}

fn round_trip<T: Clone + PartialEq>(what: &str, codec: &impl Codec<T>, value: &T) -> Result<(), String> {
    let mut out = Vec::new();
    codec.put(value, &mut out);
    if codec.len(value) != out.len() {
        return fail(&format!("{what} length did not match the bytes written"));
    }
    let mut pos = 0usize;
    let got = codec
        .take(&out, &mut pos)
        .ok_or_else(|| format!("{what} did not read what it wrote"))?;
    if pos != out.len() || got != *value {
        return fail(&format!("{what} did not round-trip"));
    }
    if out.is_empty() {
        return Ok(());
    }
    let mut pos = 0usize;
    if codec.take(&out[..out.len() - 1], &mut pos).is_some() {
        return fail(&format!("{what} accepted a short buffer"));
    }
    let mut extra = out.clone();
    extra.push(0xff);
    let mut pos = 0usize;
    match codec.take(&extra, &mut pos) {
        Some(read) if read == *value && pos == out.len() => Ok(()),
        _ => fail(&format!("{what} did not leave a trailing byte unread")),
    }
}

fn take_at<T: PartialEq>(codec: &impl Codec<T>, bytes: &[u8]) -> Option<T> {
    let mut pos = 0usize;
    codec.take(bytes, &mut pos)
}

fn wire_fields() -> Result<(), String> {
    let buf = [1u8, 2, 3, 4, 5];
    let mut pos = 0usize;
    if take_n::<4>(&buf, &mut pos) != Some([1, 2, 3, 4]) || pos != 4 {
        return fail("take_n did not read four bytes");
    }
    if take_n::<1>(&buf, &mut pos) != Some([5]) || pos != 5 {
        return fail("take_n did not continue at the next byte");
    }
    if take_n::<1>(&buf, &mut pos).is_some() || pos != 5 {
        return fail("take_n accepted input that had ended");
    }
    let mut pos = 0usize;
    if take_n::<0>(&buf, &mut pos) != Some([]) || pos != 0 {
        return fail("take_n of zero bytes failed at the start");
    }
    let mut pos = 1usize;
    if take_n::<0>(&[][..], &mut pos).is_some() {
        return fail("take_n of zero bytes accepted a position past the end");
    }
    let mut pos = usize::MAX;
    if take_n::<1>(&[0], &mut pos).is_some() || pos != usize::MAX {
        return fail("take_n accepted a length that overflows the position");
    }

    round_trip("u8 zero", &U8, &0u8)?;
    round_trip("u8 one", &U8, &1u8)?;
    round_trip("u8 max", &U8, &u8::MAX)?;
    round_trip("u16 zero", &U16, &0u16)?;
    round_trip("u16 one", &U16, &1u16)?;
    round_trip("u16 max", &U16, &u16::MAX)?;
    round_trip("u32 zero", &U32, &0u32)?;
    round_trip("u32 one", &U32, &1u32)?;
    round_trip("u32 max", &U32, &u32::MAX)?;
    round_trip("u64 zero", &U64, &0u64)?;
    round_trip("u64 one", &U64, &1u64)?;
    round_trip("u64 max", &U64, &u64::MAX)?;
    round_trip("u128 zero", &U128, &0u128)?;
    round_trip("u128 one", &U128, &1u128)?;
    round_trip("u128 max", &U128, &u128::MAX)?;
    round_trip("i64 min", &I64, &i64::MIN)?;
    round_trip("i64 minus one", &I64, &-1i64)?;
    round_trip("i64 zero", &I64, &0i64)?;
    round_trip("i64 one", &I64, &1i64)?;
    round_trip("i64 max", &I64, &i64::MAX)?;
    let _ = U8.sample(&mut Sampler::new(1, SampleMode::Smallest));
    let _ = I64.sample(&mut Sampler::new(1, SampleMode::Typical));

    round_trip("flag no", &Flag, &false)?;
    round_trip("flag yes", &Flag, &true)?;
    if take_at(&Flag, &[2]) != Some(true) || take_at(&Flag, &[255]) != Some(true) {
        return fail("flag refused a non-zero byte other than 1");
    }
    if take_at(&Flag, &[]).is_some() {
        return fail("flag accepted an empty buffer");
    }
    round_trip("flag01 no", &Flag01, &false)?;
    round_trip("flag01 yes", &Flag01, &true)?;
    if take_at(&Flag01, &[2]).is_some() || take_at(&Flag01, &[255]).is_some() {
        return fail("flag01 accepted a byte other than 0 or 1");
    }
    if take_at(&Flag01, &[]).is_some() {
        return fail("flag01 accepted an empty buffer");
    }
    let _ = Flag.sample(&mut Sampler::new(2, SampleMode::Smallest));
    let _ = Flag01.sample(&mut Sampler::new(2, SampleMode::Largest));

    round_trip("raw zero", &Raw, &[0u8; 0])?;
    round_trip("raw one", &Raw, &[0xffu8; 1])?;
    round_trip("raw four", &Raw, &[1u8, 2, 3, 4])?;
    let mut past = 1usize;
    let missed: Option<[u8; 0]> = Raw.take(&[0u8; 0], &mut past);
    if missed.is_some() {
        return fail("a zero-length raw read accepted a position past the end");
    }
    let sampled: [u8; 4] = Raw.sample(&mut Sampler::new(4, SampleMode::Typical));
    if sampled.len() != 4 {
        return fail("raw sample was not the array length");
    }

    round_trip("bytes empty", &Bytes(4), &Vec::new())?;
    round_trip("bytes one", &Bytes(4), &vec![0xff])?;
    round_trip("bytes max", &Bytes(2), &vec![1, 2])?;
    let mut over = Vec::new();
    Bytes(2).put(&vec![1, 2, 3], &mut over);
    if take_at(&Bytes(2), &over).is_some() {
        return fail("bytes accepted a length above its maximum");
    }
    if take_at(&Bytes(4), &[2, 0, 0, 0, 0xab]).is_some() {
        return fail("bytes accepted a truncated payload");
    }
    if take_at(&Bytes(4), &[0, 0, 0]).is_some() {
        return fail("bytes accepted a short length prefix");
    }
    let small = Bytes(4).sample(&mut Sampler::new(1, SampleMode::Smallest));
    let large = Bytes(4).sample(&mut Sampler::new(1, SampleMode::Largest));
    let typical = Bytes(30).sample(&mut Sampler::new(1, SampleMode::Typical));
    if !small.is_empty() || large.len() != 4 || typical.len() > 30 {
        return fail("bytes sample ignored its mode or its maximum");
    }

    round_trip("nonempty one", &NonEmptyBytes(4), &vec![1])?;
    let mut empty_payload = Vec::new();
    NonEmptyBytes(4).put(&vec![], &mut empty_payload);
    if take_at(&NonEmptyBytes(4), &empty_payload).is_some()
        || take_at(&NonEmptyBytes(0), &empty_payload).is_some()
    {
        return fail("non-empty bytes accepted an empty payload");
    }
    let nonempty = NonEmptyBytes(4).sample(&mut Sampler::new(1, SampleMode::Smallest));
    if nonempty.is_empty() {
        return fail("non-empty bytes sampled an empty payload");
    }

    round_trip("exact two", &ExactBytes(2), &vec![9, 8])?;
    round_trip("exact empty", &ExactBytes(0), &vec![])?;
    let mut shorter = Vec::new();
    ExactBytes(2).put(&vec![9], &mut shorter);
    let mut longer = Vec::new();
    ExactBytes(2).put(&vec![9, 8, 7], &mut longer);
    if take_at(&ExactBytes(2), &shorter).is_some() || take_at(&ExactBytes(2), &longer).is_some() {
        return fail("exact bytes accepted a different length");
    }
    if ExactBytes(3)
        .sample(&mut Sampler::new(1, SampleMode::Smallest))
        .len()
        != 3
    {
        return fail("exact bytes sampled the wrong length");
    }

    round_trip("bytes16 empty", &Bytes16(4), &Vec::new())?;
    round_trip("bytes16 one", &Bytes16(1), &vec![7])?;
    round_trip("bytes16 max", &Bytes16(2), &vec![1, 2])?;
    let mut over16 = Vec::new();
    Bytes16(1).put(&vec![1, 2], &mut over16);
    if take_at(&Bytes16(1), &over16).is_some() {
        return fail("bytes16 accepted a length above its maximum");
    }
    if take_at(&Bytes16(4), &[2, 0, 0xab]).is_some() || take_at(&Bytes16(4), &[0]).is_some() {
        return fail("bytes16 accepted a short buffer");
    }
    if Bytes16(3)
        .sample(&mut Sampler::new(1, SampleMode::Largest))
        .len()
        != 3
    {
        return fail("bytes16 sampled above its maximum");
    }

    round_trip("text empty", &Str(4), &String::new())?;
    round_trip("text one", &Str(4), &"a".to_owned())?;
    round_trip("text wide", &Str(4), &"é".to_owned())?;
    let mut too_long = Vec::new();
    Str(1).put(&"ab".to_owned(), &mut too_long);
    if take_at(&Str(1), &too_long).is_some() {
        return fail("text accepted more bytes than its maximum");
    }
    if take_at(&Str(4), &[1, 0, 0, 0, 0xff]).is_some() {
        return fail("text accepted a byte that is not utf-8");
    }
    let tiny = Str(4).sample(&mut Sampler::new(1, SampleMode::Smallest));
    let full = Str(4).sample(&mut Sampler::new(1, SampleMode::Largest));
    if !tiny.is_empty() || full.len() != 4 {
        return fail("text sample ignored its mode");
    }

    let list = List8(0..=2, U8);
    round_trip("list8 empty", &list, &Vec::<u8>::new())?;
    round_trip("list8 one", &list, &vec![7u8])?;
    round_trip("list8 max", &list, &vec![1u8, 2])?;
    let mut three = Vec::new();
    list.put(&vec![1u8, 2, 3], &mut three);
    if take_at(&list, &three).is_some() {
        return fail("a list accepted a count above its range");
    }
    if take_at(&List8(0..=2, U8), &[2]).is_some() {
        return fail("a list accepted a count larger than the bytes left");
    }
    if take_at(&List8(0..=2, U16), &[1, 0x01]).is_some() {
        return fail("a list accepted an item that was cut short");
    }
    let exactly = List8(1..=1, U8);
    if take_at(&exactly, &[0]).is_some() {
        return fail("a list accepted a count below its range");
    }
    round_trip("list8 exactly one", &exactly, &vec![9u8])?;
    if List8(0..=2, U8)
        .sample(&mut Sampler::new(1, SampleMode::Smallest))
        .is_empty()
        != true
        || List8(0..=2, U8)
            .sample(&mut Sampler::new(1, SampleMode::Largest))
            .len()
            != 2
        || List8(1..=2, U8)
            .sample(&mut Sampler::new(1, SampleMode::Smallest))
            .len()
            != 1
    {
        return fail("list8 sample ignored its mode or its range");
    }

    let list16 = List16(0..=1, U8);
    round_trip("list16 empty", &list16, &Vec::<u8>::new())?;
    round_trip("list16 one", &list16, &vec![4u8])?;
    let mut two16 = Vec::new();
    list16.put(&vec![1u8, 2], &mut two16);
    if take_at(&list16, &two16).is_some() || take_at(&list16, &[1]).is_some() {
        return fail("list16 accepted a count above its range or a short count");
    }
    if List16(0..=2, U8)
        .sample(&mut Sampler::new(1, SampleMode::Largest))
        .len()
        != 2
    {
        return fail("list16 sample ignored its maximum");
    }

    let list32 = List32(0..=1, U8);
    round_trip("list32 empty", &list32, &Vec::<u8>::new())?;
    round_trip("list32 one", &list32, &vec![4u8])?;
    let mut two32 = Vec::new();
    list32.put(&vec![1u8, 2], &mut two32);
    if take_at(&list32, &two32).is_some() || take_at(&list32, &[1, 0, 0]).is_some() {
        return fail("list32 accepted a count above its range or a short count");
    }
    if List32(0..=2, U8)
        .sample(&mut Sampler::new(1, SampleMode::Largest))
        .len()
        != 2
    {
        return fail("list32 sample ignored its maximum");
    }

    let unique = Unique32(0..=2, U8);
    round_trip("unique empty", &unique, &Vec::<u8>::new())?;
    round_trip("unique two", &unique, &vec![1u8, 2])?;
    let mut dup = Vec::new();
    unique.put(&vec![1u8, 1], &mut dup);
    let mut unique_three = Vec::new();
    unique.put(&vec![1u8, 2, 3], &mut unique_three);
    if take_at(&unique, &dup).is_some() {
        return fail("a unique list accepted a repeated item");
    }
    if take_at(&unique, &unique_three).is_some() {
        return fail("a unique list accepted a count above its range");
    }
    let sampled_unique = Unique32(0..=2, U8).sample(&mut Sampler::new(1, SampleMode::Largest));
    if sampled_unique.len() != 2 || sampled_unique[0] == sampled_unique[1] {
        return fail("a unique sample repeated an item or ignored its maximum");
    }

    let optional = Opt(U8);
    round_trip("opt absent", &optional, &None)?;
    round_trip("opt present", &optional, &Some(7u8))?;
    if take_at(&optional, &[2]).is_some() {
        return fail("an optional field accepted a flag other than 0 or 1");
    }
    if take_at(&optional, &[1]).is_some() || take_at(&optional, &[]).is_some() {
        return fail("an optional field accepted a truncated value");
    }
    if Opt(U8)
        .sample(&mut Sampler::new(1, SampleMode::Smallest))
        .is_some()
        || Opt(U8)
            .sample(&mut Sampler::new(1, SampleMode::Typical))
            .is_none()
        || Opt(U8)
            .sample(&mut Sampler::new(1, SampleMode::Largest))
            .is_none()
    {
        return fail("an optional sample ignored its mode");
    }

    round_trip("tuple2", &(U8, U8), &(0u8, 255u8))?;
    round_trip("tuple3", &(U8, U16, Flag), &(1u8, 2u16, false))?;
    round_trip("tuple4", &(U8, U8, U8, U8), &(0u8, 1u8, 2u8, 3u8))?;
    round_trip("tuple5", &(U8, U8, U8, U8, U8), &(0u8, 1, 2, 3, 4))?;
    round_trip("tuple6", &(U8, U8, U8, U8, U8, U8), &(0u8, 1, 2, 3, 4, 5))?;
    round_trip(
        "tuple7",
        &(U8, U8, U8, U8, U8, U8, U8),
        &(0u8, 1, 2, 3, 4, 5, 6),
    )?;
    round_trip(
        "tuple8",
        &(U8, U8, U8, U8, U8, U8, U8, U8),
        &(0u8, 1, 2, 3, 4, 5, 6, 7),
    )?;
    round_trip(
        "tuple9",
        &(U8, U8, U8, U8, U8, U8, U8, U8, U8),
        &(0u8, 1, 2, 3, 4, 5, 6, 7, 8),
    )?;
    round_trip(
        "tuple10",
        &(U8, U8, U8, U8, U8, U8, U8, U8, U8, U8),
        &(0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    )?;

    sampler()?;
    Ok(())
}

fn sampler() -> Result<(), String> {
    let first = Sampler::new(0, SampleMode::Smallest).next();
    let again = Sampler::new(0, SampleMode::Largest).next();
    if first != again {
        return fail("a sampler with the same seed was not stable");
    }
    if Sampler::new(0, SampleMode::Smallest).next() == Sampler::new(1, SampleMode::Smallest).next()
    {
        return fail("a sampler ignored its seed");
    }
    for (min, max) in [(0usize, 0usize), (0, 1), (1, 1), (0, 24), (3, 10)] {
        let small = Sampler::new(1, SampleMode::Smallest).length(min, max);
        let large = Sampler::new(1, SampleMode::Largest).length(min, max);
        let mid = Sampler::new(1, SampleMode::Typical).length(min, max);
        if small != min || large != max || !(min..=max).contains(&mid) {
            return fail("a sampled length left its mode");
        }
        let small = Sampler::new(1, SampleMode::Smallest).count(min, max);
        let large = Sampler::new(1, SampleMode::Largest).count(min, max);
        let mid = Sampler::new(1, SampleMode::Typical).count(min, max);
        if small != min || large != max || !(min..=max).contains(&mid) {
            return fail("a sampled count left its mode");
        }
    }
    if !Sampler::new(0, SampleMode::Smallest).text(0).is_empty() {
        return fail("sampler text of length 0 was not empty");
    }
    let one = Sampler::new(0, SampleMode::Smallest).text(1);
    if one.len() != 1 || !one.is_ascii() {
        return fail("sampler text of length 1 was not one ascii byte");
    }
    let mut saw_wide = false;
    let mut saw_ascii = false;
    for seed in 0..64u64 {
        let text = Sampler::new(seed, SampleMode::Typical).text(8);
        if text.len() != 8 {
            return fail("sampler text was not the requested length");
        }
        saw_wide |= text.contains('é');
        saw_ascii |= text.chars().all(|c| c.is_ascii());
    }
    if !saw_wide || !saw_ascii {
        return fail("sampler text missed either the wide character or the ascii character");
    }
    let mut empty = [0u8; 0];
    Sampler::new(3, SampleMode::Smallest).fill(&mut empty);
    let mut left = [0u8; 4];
    let mut right = [0u8; 4];
    Sampler::new(3, SampleMode::Smallest).fill(&mut left);
    Sampler::new(3, SampleMode::Largest).fill(&mut right);
    if left != right || left == [0; 4] {
        return fail("sampler fill was not a pure function of its seed");
    }
    if !Sampler::new(3, SampleMode::Smallest).bytes(0).is_empty()
        || Sampler::new(3, SampleMode::Smallest).bytes(4) != left
    {
        return fail("sampler bytes did not match fill");
    }
    Ok(())
}

mod messages {
    use super::fail;
    use crate::wire::{SampleMode, U8, U16};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) enum ProbeMsg {
        Ping,
        Num { n: u8 },
        Pair { lo: u16, hi: u16 },
        Hand { n: u8 },
    }

    mod hand {
        use super::ProbeMsg;

        pub(super) fn msg_size(message: &ProbeMsg) -> usize {
            match message {
                ProbeMsg::Hand { .. } => 2,
                _ => 0,
            }
        }

        pub(super) fn encode_msg(message: &ProbeMsg, out: &mut Vec<u8>) {
            if let ProbeMsg::Hand { n } = message {
                out.push(9);
                out.push(*n);
            }
        }

        pub(super) fn decode_msg(tag: u8, bytes: &[u8]) -> Option<ProbeMsg> {
            if tag == 9 && bytes.len() == 2 && bytes[0] == 9 {
                Some(ProbeMsg::Hand { n: bytes[1] })
            } else {
                None
            }
        }
    }

    crate::wire_table! {
        ProbeMsg, delegates(encode_msg, decode_msg, msg_size);
        1 => Ping,
        2 => Num { n: U8 },
        3 => Pair { lo: U16, hi: U16 } if lo <= hi,
        9 => [Hand] via hand,
    }

    pub(super) fn check() -> Result<(), String> {
        if TAGS != [(1, "Ping"), (2, "Num"), (3, "Pair")] {
            return fail("the message table tags changed");
        }
        let ping = ProbeMsg::Ping;
        let mut out = Vec::new();
        encode_into(&ping, &mut out);
        if size_hint(&ping) != 1 || out != [1] || decode(&out) != Some(ProbeMsg::Ping) {
            return fail("a unit message did not round-trip");
        }
        if decode(&[1, 0]).is_some() {
            return fail("a unit message accepted a trailing byte");
        }
        for n in [0u8, 1, 255] {
            let msg = ProbeMsg::Num { n };
            let mut out = Vec::new();
            encode_into(&msg, &mut out);
            if size_hint(&msg) != out.len() || decode(&out) != Some(msg) {
                return fail("a one-byte message did not round-trip");
            }
        }
        if decode(&[2]).is_some() {
            return fail("a one-byte message accepted a short buffer");
        }
        for (lo, hi, ok) in [(0u16, 0u16, true), (1, 1, true), (1, 2, true), (2, 1, false)] {
            let msg = ProbeMsg::Pair { lo, hi };
            let mut out = Vec::new();
            encode_into(&msg, &mut out);
            let got = decode(&out);
            if ok {
                if got != Some(msg) {
                    return fail("a pair inside its rule was refused");
                }
            } else if got.is_some() {
                return fail("a pair outside its rule was accepted");
            }
        }
        if decode(&[3, 1, 0]).is_some() {
            return fail("a pair accepted a short buffer");
        }
        let hand_msg = ProbeMsg::Hand { n: 7 };
        let mut out = Vec::new();
        encode_into(&hand_msg, &mut out);
        if size_hint(&hand_msg) != 2
            || out != [9, 7]
            || decode(&out) != Some(ProbeMsg::Hand { n: 7 })
        {
            return fail("a hand-written message did not round-trip");
        }
        if decode(&[9]).is_some() || decode(&[9, 7, 1]).is_some() {
            return fail("a hand-written message accepted a short or a long buffer");
        }
        if decode(&[]).is_some()
            || decode(&[0]).is_some()
            || decode(&[4]).is_some()
            || decode(&[8]).is_some()
            || decode(&[255]).is_some()
        {
            return fail("the message table accepted an unknown tag or an empty buffer");
        }
        let mut two = Vec::new();
        encode_into(&ProbeMsg::Ping, &mut two);
        encode_into(&ProbeMsg::Num { n: 5 }, &mut two);
        let mut pos = 0usize;
        let first = decode_from(&two, &mut pos);
        let second = decode_from(&two, &mut pos);
        if first != Some(ProbeMsg::Ping)
            || second != Some(ProbeMsg::Num { n: 5 })
            || pos != two.len()
        {
            return fail("decode_from did not walk two messages");
        }
        if decode(&two).is_some() {
            return fail("decode accepted a buffer that held more than one message");
        }
        for mode in [SampleMode::Smallest, SampleMode::Typical, SampleMode::Largest] {
            let sampled = samples(mode);
            if sampled.len() != 3 {
                return fail("the message table did not sample each field message");
            }
            for sample in &sampled {
                let mut out = Vec::new();
                encode_into(sample, &mut out);
                if size_hint(sample) != out.len() || decode(&out).as_ref() != Some(sample) {
                    return fail("a sampled message did not round-trip");
                }
                if let ProbeMsg::Pair { lo, hi } = sample
                    && lo > hi
                {
                    return fail("a sampled pair broke its rule");
                }
            }
        }
        Ok(())
    }
}

mod records {
    use super::fail;
    use crate::wire::{SampleMode, U8, U16};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) enum ProbeRec {
        Note { n: u8 },
        Bare(u16),
    }

    const TAG_NOTE: u8 = 4;

    crate::payload_table! {
        ProbeRec;
        TAG_NOTE => Note { n: U8 },
        2u8 => Bare(n: U16),
    }

    pub(super) fn check() -> Result<(), String> {
        if TAGS != [(4, "Note"), (2, "Bare")] {
            return fail("the record table tags changed");
        }
        for n in [0u8, 1, 255] {
            let rec = ProbeRec::Note { n };
            let mut out = Vec::new();
            let tag = encode_into(&rec, &mut out);
            if tag != TAG_NOTE || out != [n] || size_hint(&rec) != 1 || decode(tag, &out) != Some(rec)
            {
                return fail("a note record did not round-trip");
            }
        }
        if decode(TAG_NOTE, &[9, 0]).is_some() || decode(TAG_NOTE, &[]).is_some() {
            return fail("a note record accepted a trailing or a missing byte");
        }
        let bare = ProbeRec::Bare(1);
        let mut out = Vec::new();
        let tag = encode_into(&bare, &mut out);
        if tag != 2 || out != [1, 0] || size_hint(&bare) != 2 || decode(2, &out) != Some(bare) {
            return fail("a bare record did not round-trip");
        }
        if decode(2, &[1]).is_some() || decode(2, &[1, 0, 0]).is_some() {
            return fail("a bare record accepted a short or a long payload");
        }
        if decode(0, &[0]).is_some() || decode(1, &[0]).is_some() || decode(255, &[]).is_some() {
            return fail("the record table accepted an unknown tag");
        }
        for mode in [SampleMode::Smallest, SampleMode::Typical, SampleMode::Largest] {
            let sampled = samples(mode);
            if sampled.len() != 2 {
                return fail("the record table did not sample each record");
            }
            for sample in &sampled {
                let mut out = Vec::new();
                let tag = encode_into(sample, &mut out);
                if size_hint(sample) != out.len() || decode(tag, &out).as_ref() != Some(sample) {
                    return fail("a sampled record did not round-trip");
                }
            }
        }
        Ok(())
    }
}

mod shapes {
    use super::fail;
    use crate::wire::{Codec, SampleMode, Sampler, U8};

    struct Ordered {
        lo: u8,
        hi: u8,
    }

    fn lo_le_hi(value: &Ordered) -> bool {
        value.lo <= value.hi
    }

    crate::struct_codec! {
        OrderedCodec for Ordered {
            lo: U8,
            hi: U8,
        }
        accept lo_le_hi
    }

    struct Plain {
        n: u8,
    }

    crate::struct_codec! {
        PlainCodec for Plain { n: U8 }
    }

    fn round(codec: &impl Codec<Ordered>, value_lo: u8, value_hi: u8, ok: bool) -> Result<(), String> {
        let value = Ordered {
            lo: value_lo,
            hi: value_hi,
        };
        let mut out = Vec::new();
        codec.put(&value, &mut out);
        if codec.len(&value) != out.len() {
            return fail("a struct codec length did not match the bytes written");
        }
        let mut pos = 0usize;
        let got = codec.take(&out, &mut pos);
        if ok {
            let Some(got) = got else {
                return fail("a struct inside its rule was refused");
            };
            if pos != out.len() || got.lo != value_lo || got.hi != value_hi {
                return fail("a struct inside its rule did not round-trip");
            }
        } else if got.is_some() {
            return fail("a struct outside its rule was accepted");
        }
        if ok {
            let mut pos = 0usize;
            if codec.take(&out[..out.len() - 1], &mut pos).is_some() {
                return fail("a struct accepted a short buffer");
            }
        }
        Ok(())
    }

    pub(super) fn check() -> Result<(), String> {
        round(&OrderedCodec, 0, 0, true)?;
        round(&OrderedCodec, 1, 1, true)?;
        round(&OrderedCodec, 1, 2, true)?;
        round(&OrderedCodec, 2, 1, false)?;
        for mode in [SampleMode::Smallest, SampleMode::Typical, SampleMode::Largest] {
            let sample = OrderedCodec.sample(&mut Sampler::new(1, mode));
            if sample.lo > sample.hi {
                return fail("a sampled struct broke its rule");
            }
            round(&OrderedCodec, sample.lo, sample.hi, true)?;
        }

        for n in [0u8, 1, 255] {
            let value = Plain { n };
            let mut out = Vec::new();
            PlainCodec.put(&value, &mut out);
            let mut pos = 0usize;
            let got = PlainCodec
                .take(&out, &mut pos)
                .ok_or_else(|| "a plain struct did not read what it wrote".to_owned())?;
            if PlainCodec.len(&value) != 1 || pos != 1 || got.n != n {
                return fail("a plain struct did not round-trip");
            }
        }
        if PlainCodec.take(&[], &mut 0).is_some() {
            return fail("a plain struct accepted an empty buffer");
        }
        let sampled = PlainCodec.sample(&mut Sampler::new(9, SampleMode::Typical));
        let mut out = Vec::new();
        PlainCodec.put(&sampled, &mut out);
        if PlainCodec.take(&out, &mut 0).map(|v| v.n) != Some(sampled.n) {
            return fail("a sampled plain struct did not round-trip");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
