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

//! **Look-alike address protection**: is this a recipient the wallet knows, a new one, or one
//! made to look like one it knows?
//!
//! Address poisoning works because people check the first and last few characters of an address
//! and skip the middle. A scammer makes an address that starts and ends like one you've paid, then
//! slips it into your history or clipboard. [`check_recipient`] compares the recipient with your
//! contacts and the addresses you've paid before:
//!
//! - the same recipient: [`RecipientCheck::Known`];
//! - same start and end but a different middle (or, for `@handles`, the same name once
//!   look-alike letters such as `0`/`o` and `rn`/`m` are folded): [`RecipientCheck::LookAlike`];
//! - otherwise [`RecipientCheck::New`], a first payment.
//!
//! [`check_words`] lets two people confirm each other's address: each enters their own address
//! and the other's, and both apps show the same four words only if both have the right addresses.
//! They read them aloud or compare screens.

use xcr_crypto::{domain_hash, parse_payable_address};

use crate::mnemonic::word_at;
use crate::recipient::{Recipient, parse_recipient};

/// Characters at each end that must match for two different addresses to count as look-alikes.
pub const LOOK_ALIKE_END_CHARS: usize = 3;

/// Words in an address check code: 44 bits.
pub const CHECK_WORDS: usize = 4;

/// One address the wallet knows: a contact (with a name) or someone it has paid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownRecipient {
    pub address: String,
    /// The contact's name, if it's a contact.
    pub name: Option<String>,
    /// Both people compared check words for this address.
    pub confirmed: bool,
}

/// What [`check_recipient`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientCheck {
    /// A recipient the wallet knows.
    Known(KnownRecipient),
    /// Never paid and not a contact.
    New,
    /// Looks like `like` but isn't it.
    LookAlike {
        like: KnownRecipient,
        /// How they match, for the warning: "starts 9f2 and ends 1aa".
        how: String,
    },
}

/// The form an address is compared in: a recipient as `parse_recipient` classifies it, with a
/// full payable pocket compared by its raw 64-hex value (labeled `address:…` forms included).
/// Unrecognised text is trimmed and lower-cased.
pub fn canonical_address(input: &str) -> String {
    match parse_recipient(input).map(|p| p.recipient) {
        Ok(Recipient::Pocket(p)) => {
            if let Some(addr) = xcr_crypto::parse_payable_address(&p) {
                addr.to_hex()
            } else {
                p
            }
        }
        Ok(r) => r.as_str().to_owned(),
        Err(_) => input.trim().to_ascii_lowercase(),
    }
}

/// Splits a canonical address into a kind (its prefix) and the part that varies.
fn split_kind(a: &str) -> (&str, &str) {
    for prefix in [
        "address/private:",
        "address/shielded:",
        "address:",
        "node:",
        "xcrsid1_",
        "@",
    ] {
        if let Some(rest) = a.strip_prefix(prefix) {
            return (prefix, rest);
        }
    }
    // Raw 64-hex pockets share one kind so look-alike checks compare the hex body.
    if a.len() == 64 && a.bytes().all(|b| b.is_ascii_hexdigit()) {
        return ("", a);
    }
    match a.find(['_', ':']) {
        Some(i) => a.split_at(i + 1),
        None => ("", a),
    }
}

/// A handle with look-alike letters folded together, so `@paypa1` and `@paypal` compare equal.
fn handle_skeleton(name: &str) -> String {
    let folded = name.replace("rn", "m").replace("vv", "w");
    folded
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' | '!' | '|' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '9' => 'g',
            c => c,
        })
        .collect()
}

/// `true` if `a` and `b` (canonical, different) look the same at a glance. Returns how.
fn look_alike(a: &str, b: &str) -> Option<String> {
    if a == b {
        return None;
    }
    let (ka, ra) = split_kind(a);
    let (kb, rb) = split_kind(b);
    if ka != kb {
        return None;
    }
    if ka == "@" {
        return (handle_skeleton(ra) == handle_skeleton(rb))
            .then(|| format!("{a} and {b} differ only in look-alike letters"));
    }
    let n = LOOK_ALIKE_END_CHARS;
    if ra.len() < 2 * n + 2 || rb.len() < 2 * n + 2 || !ra.is_ascii() || !rb.is_ascii() {
        return None;
    }
    let (head, tail) = (&ra[..n], &ra[ra.len() - n..]);
    (head == &rb[..n] && tail == &rb[rb.len() - n..])
        .then(|| format!("both start {ka}{head} and end {tail}, but the middle differs"))
}

/// Checks `to` against the wallet's contacts and past recipients. A look-alike wins over a
/// match, so planting a near-copy next to a real contact still warns.
pub fn check_recipient(to: &str, known: &[KnownRecipient]) -> RecipientCheck {
    let target = canonical_address(to);
    for k in known {
        if let Some(how) = look_alike(&target, &canonical_address(&k.address))
            && !known
                .iter()
                .any(|other| canonical_address(&other.address) == target)
        {
            return RecipientCheck::LookAlike {
                like: k.clone(),
                how,
            };
        }
    }
    // Prefer the contact entry (it has a name) when both a contact and a past payment match.
    let mut found: Option<&KnownRecipient> = None;
    for k in known {
        if canonical_address(&k.address) == target
            && found.is_none_or(|f| f.name.is_none() && k.name.is_some())
        {
            found = Some(k);
        }
    }
    found.map_or(RecipientCheck::New, |k| RecipientCheck::Known(k.clone()))
}

/// Four words both people see only if each has the other's right address. Order doesn't
/// matter: `check_words(mine, theirs)` on one phone equals `check_words(theirs, mine)` on the
/// other.
pub fn check_words(my_address: &str, their_address: &str) -> String {
    let a = canonical_address(my_address);
    let b = canonical_address(their_address);
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let h = domain_hash(
        "XCR.ADDRESS_CHECK.WORDS.V1",
        &[lo.as_bytes(), hi.as_bytes()],
    )
    .0;
    let bits = u64::from_le_bytes(h[..8].try_into().expect("8 bytes"));
    (0..CHECK_WORDS)
        .map(|i| word_at(((bits >> (11 * i)) & 0x7ff) as u16))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `true` if `typed` (in any case and spacing) is `expected`.
pub fn check_words_match(expected: &str, typed: &str) -> bool {
    let norm = |s: &str| {
        s.split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>()
    };
    norm(expected) == norm(typed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(addr: &str, name: &str) -> KnownRecipient {
        KnownRecipient {
            address: addr.into(),
            name: Some(name.into()),
            confirmed: false,
        }
    }

    fn paid(addr: &str) -> KnownRecipient {
        KnownRecipient {
            address: addr.into(),
            name: None,
            confirmed: false,
        }
    }

    #[test]
    fn a_known_recipient_matches_in_any_form() {
        let hex = format!("9f2c41aa0b7e{}", "00".repeat(26));
        let addr = xcr_crypto::parse_payable_address(&hex).unwrap();
        let labeled = xcr_crypto::format_payable_address(&addr);
        let known = [contact(&labeled, "Maya")];
        for to in [labeled.as_str(), hex.as_str(), &hex.to_ascii_uppercase()] {
            assert!(
                matches!(check_recipient(to, &known), RecipientCheck::Known(k) if k.name.as_deref() == Some("Maya")),
                "{to}"
            );
        }
    }

    #[test]
    fn same_start_and_end_with_a_new_middle_is_flagged() {
        // 64-hex bodies that share the first and last three hex digits.
        let a = format!("9f2{}b7e", "c".repeat(58));
        let b = format!("9f2{}b7e", "d".repeat(58));
        let known = [paid(&a)];
        match check_recipient(&b, &known) {
            RecipientCheck::LookAlike { like, how } => {
                assert_eq!(like.address, a);
                assert!(how.contains("9f2") && how.contains("b7e"), "{how}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            check_recipient(&format!("123{}abc", "0".repeat(58)), &known),
            RecipientCheck::New
        );
    }

    #[test]
    fn look_alike_handles_are_flagged() {
        let known = [contact("@paypal", "Shop")];
        assert!(matches!(
            check_recipient("@paypa1", &known),
            RecipientCheck::LookAlike { .. }
        ));
        assert!(matches!(
            check_recipient("@rnaya", &[contact("@maya", "Maya")]),
            RecipientCheck::LookAlike { .. }
        ));
        assert_eq!(check_recipient("@sam", &known), RecipientCheck::New);
    }

    #[test]
    fn a_planted_copy_warns_even_beside_the_real_contact() {
        let real = format!("9f2{}b7e", "c".repeat(58));
        let fake = format!("9f2{}b7e", "f".repeat(58));
        let known = [contact(&real, "Maya")];
        assert!(matches!(
            check_recipient(&fake, &known),
            RecipientCheck::LookAlike { .. }
        ));
        let both = [contact(&real, "Maya"), paid(&fake)];
        assert!(matches!(
            check_recipient(&fake, &both),
            RecipientCheck::Known(_)
        ));
    }

    #[test]
    fn check_words_agree_only_when_both_addresses_are_right() {
        let me = format!("{}{}", "aa".repeat(6), "00".repeat(26));
        let maya = format!("9f2c41aa0b7e{}", "00".repeat(26));
        let w = check_words(&me, &maya);
        assert_eq!(w.split(' ').count(), CHECK_WORDS);
        assert_eq!(w, check_words(&maya, &me));
        assert_eq!(w, check_words(&me.to_ascii_uppercase(), &maya));
        assert_ne!(
            w,
            check_words(&me, &format!("9f2c41aa0b7f{}", "00".repeat(26)))
        );
        assert!(check_words_match(&w, &w.to_uppercase().replace(' ', "   ")));
        assert!(!check_words_match(&w, "amber amber amber amber"));
    }
}
