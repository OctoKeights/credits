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

//! Wallet/UI address text: a word, a value, and a checksum that binds the two.
//!
//! Printed forms (never on the wire):
//! - public payable: `address:` + 64 hex + 8-hex checksum
//! - private stealth: `address/private:` + stealth bytes as hex + checksum
//! - shielded pool: `address/shielded:` + pool bytes as hex + checksum
//! - node identity: `node:` + 64 hex + checksum
//!
//! Handles stay `@maya`. The checksum is the first four bytes of
//! [`domain_hash`](crate::domain_hash) over `XCR.ADDRESS.TEXT.V1` with parts
//! `[word_ascii, value_bytes]`, shown as eight lowercase hex characters. Changing the word
//! (for example `node` → `address`) fails the check. Protocol messages still carry only the
//! raw value bytes.

use xcr_types::{Address, decode_hex_array, decode_hex_vec, hex_encode_into};

use crate::ct::ct_eq_slice;
use crate::domain_hash;

/// Word for a public payable Pocket address.
pub const WORD_ADDRESS: &str = "address";
/// Word for a private stealth meta-address.
pub const WORD_PRIVATE: &str = "address/private";
/// Word for a shielded-pool receiving address.
pub const WORD_SHIELDED: &str = "address/shielded";
/// Word for a node identity (not payable).
pub const WORD_NODE: &str = "node";

const DOMAIN: &str = "XCR.ADDRESS.TEXT.V1";
const CHECKSUM_HEX_LEN: usize = 8;

/// First four bytes of `domain_hash("XCR.ADDRESS.TEXT.V1", [word, value])`.
pub fn address_text_checksum(word: &str, value: &[u8]) -> [u8; 4] {
    let h = domain_hash(DOMAIN, &[word.as_bytes(), value]).0;
    [h[0], h[1], h[2], h[3]]
}

/// `<word>:` + lowercase hex(value) + 8 lowercase hex checksum characters.
pub fn format_address_text(word: &str, value: &[u8]) -> String {
    let mut out = String::with_capacity(word.len() + 1 + value.len() * 2 + CHECKSUM_HEX_LEN);
    out.push_str(word);
    out.push(':');
    hex_encode_into(&mut out, value);
    hex_encode_into(&mut out, &address_text_checksum(word, value));
    out
}

/// Public payable form: `address:` + 64 hex + checksum.
pub fn format_payable_address(address: &Address) -> String {
    format_address_text(WORD_ADDRESS, address.as_bytes())
}

/// Node identity form: `node:` + 64 hex + checksum. Not payable.
pub fn format_node_address(address: &Address) -> String {
    format_address_text(WORD_NODE, address.as_bytes())
}

/// Private stealth form: `address/private:` + hex(meta bytes) + checksum.
pub fn format_private_address(meta_bytes: &[u8]) -> String {
    format_address_text(WORD_PRIVATE, meta_bytes)
}

/// Shielded pool form: `address/shielded:` + hex(pool bytes) + checksum.
pub fn format_shielded_address(pool_bytes: &[u8]) -> String {
    format_address_text(WORD_SHIELDED, pool_bytes)
}

/// Parses `<word>:` + hex(value) + 8-hex checksum. Returns the raw value bytes.
pub fn parse_address_text(word: &str, text: &str) -> Option<Vec<u8>> {
    let t = text.trim();
    let rest = strip_word_prefix(word, t)?;
    if rest.len() < CHECKSUM_HEX_LEN + 2 || (rest.len() % 2) != 0 {
        return None;
    }
    let value_hex_len = rest.len() - CHECKSUM_HEX_LEN;
    let (value_hex, sum_hex) = rest.split_at(value_hex_len);
    let value = decode_hex_vec(value_hex)?;
    let got = decode_hex_array::<4>(sum_hex)?;
    let expect = address_text_checksum(word, &value);
    ct_eq_slice(&got, &expect).then_some(value)
}

/// `true` if `text` is a `node:` string (checksummed or at least the word), case-insensitive word.
pub fn is_node_address_text(text: &str) -> bool {
    let t = text.trim();
    strip_word_prefix(WORD_NODE, t).is_some()
        || (t.len() >= 5 && t[..5].eq_ignore_ascii_case("node_"))
}

/// Parses a public payable address: `address:…checksum`, or raw 64 hex (existing product form).
pub fn parse_payable_address(text: &str) -> Option<Address> {
    let t = text.trim();
    if is_node_address_text(t) {
        return None;
    }
    if let Some(bytes) = parse_address_text(WORD_ADDRESS, t) {
        let arr: [u8; 32] = bytes.try_into().ok()?;
        return Some(Address::from_bytes(arr));
    }
    if t.len() == 64 {
        return decode_hex_array::<32>(t).map(Address::from_bytes);
    }
    None
}

/// Parses a node identity string. Payments must not call this for recipients.
pub fn parse_node_address(text: &str) -> Option<Address> {
    let bytes = parse_address_text(WORD_NODE, text.trim())?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Address::from_bytes(arr))
}

fn strip_word_prefix<'a>(word: &str, text: &'a str) -> Option<&'a str> {
    let colon = text.find(':')?;
    let (got, rest) = text.split_at(colon);
    if !got.eq_ignore_ascii_case(word) {
        return None;
    }
    Some(&rest[1..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::Sha256;

    /// Documents the exact checksum bytes: length-prefixed domain + word + value via domain_hash.
    #[test]
    fn checksum_bytes_are_domain_hash_of_word_and_value() {
        let word = WORD_ADDRESS;
        let value = [0x11u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(&(DOMAIN.len() as u32).to_le_bytes());
        hasher.update(DOMAIN.as_bytes());
        hasher.update(&2u32.to_le_bytes());
        hasher.update(&(word.len() as u64).to_le_bytes());
        hasher.update(word.as_bytes());
        hasher.update(&(value.len() as u64).to_le_bytes());
        hasher.update(&value);
        let digest = hasher.finalize();
        assert_eq!(
            address_text_checksum(word, &value),
            [digest[0], digest[1], digest[2], digest[3]]
        );
    }

    #[test]
    fn payable_and_node_round_trip_and_cross_word_fails() {
        let addr = Address::from_bytes([0xab; 32]);
        let pay = format_payable_address(&addr);
        assert!(pay.starts_with("address:"));
        assert_eq!(pay.len(), "address:".len() + 64 + 8);
        assert_eq!(parse_payable_address(&pay), Some(addr));
        assert_eq!(parse_payable_address(&pay.to_ascii_uppercase()), Some(addr));

        let node = format_node_address(&addr);
        assert!(node.starts_with("node:"));
        assert_eq!(parse_node_address(&node), Some(addr));
        // Same value under the other word fails the checksum.
        assert!(parse_payable_address(&node).is_none());
        assert!(parse_node_address(&pay).is_none());
        let swapped = format!("address:{}", &node["node:".len()..]);
        assert!(parse_payable_address(&swapped).is_none());
    }

    #[test]
    fn raw_64_hex_still_parses_as_payable() {
        let addr = Address::from_bytes([0xcd; 32]);
        let hex = xcr_types::hex_encode(addr.as_bytes());
        assert_eq!(parse_payable_address(&hex), Some(addr));
        assert_eq!(parse_payable_address(&hex.to_ascii_uppercase()), Some(addr));
    }

    #[test]
    fn node_strings_are_detected_for_payment_refusal() {
        let addr = Address::from_bytes([0xef; 32]);
        assert!(is_node_address_text(&format_node_address(&addr)));
        assert!(is_node_address_text(&format!(
            "node_{}",
            xcr_types::hex_encode(addr.as_bytes())
        )));
        assert!(!is_node_address_text(&format_payable_address(&addr)));
    }

    #[test]
    fn private_and_shielded_round_trip() {
        let stealth = vec![0x42u8; 48];
        let text = format_private_address(&stealth);
        assert!(text.starts_with("address/private:"));
        assert_eq!(parse_address_text(WORD_PRIVATE, &text), Some(stealth));

        let pool = vec![0x7eu8; 40];
        let text = format_shielded_address(&pool);
        assert!(text.starts_with("address/shielded:"));
        assert_eq!(parse_address_text(WORD_SHIELDED, &text), Some(pool));
    }

    #[test]
    fn a_flipped_checksum_bit_is_refused() {
        let addr = Address::from_bytes([1u8; 32]);
        let mut text = format_payable_address(&addr);
        let last = text.pop().unwrap();
        let flipped = if last == '0' { '1' } else { '0' };
        text.push(flipped);
        assert!(parse_payable_address(&text).is_none());
    }
}
