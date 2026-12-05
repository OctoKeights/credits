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

//! **Long codes in short pieces.**
//!
//! Quantum-safe signatures are about 5.4 KB, so a signed payment is far too long for one QR code
//! a phone can read off another phone's screen, or for one text message. This module carries any
//! long code as numbered parts (`xcrpart1_<id>_<i>_<n>_<text>`):
//!
//! - **On screen:** the payer's phone shows the parts one after another, and the other phone's
//!   camera keeps scanning until it has them all, in any order.
//! - **By text message or another store-and-forward channel:** each part fits in one message,
//!   and a gateway joins them again.
//!
//! The text is url-safe base64 ([`b64url_encode`]), which contains only characters that the
//! basic SMS alphabet (GSM 03.38) and QR byte mode both carry unchanged. Parts carry no secret
//! and no authority: whatever they join into is checked in full (its signature) by whoever uses
//! it, and a part from another code, or one changed in transit, makes the joined code fail that
//! check, or the id check here, rather than become something else.

use xcr_crypto::domain_hash;

/// Prefix of one part of a long code.
pub const PART_PREFIX: &str = "xcrpart1_";

/// Characters of code per part shown as a QR code: about a version 20 code, which a phone
/// camera reads off another phone's screen in a fraction of a second.
pub const QR_PART_CHARS: usize = 800;

/// Characters of code per part sent as a text message, so that with its header a part stays
/// within one 160-character SMS.
pub const SMS_PART_CHARS: usize = 130;

/// Most parts one code may be split into.
pub const MAX_PARTS: usize = 250;

pub use xcr_codec::base64url::*;

/// Eight hex characters naming a long code, so parts of two codes never mix.
fn code_id(text: &str) -> String {
    let h = domain_hash("XCR.TEXT.PARTS.V1", &[text.as_bytes()]);
    crate::hex::hex_encode(&h.as_bytes()[..4])
}

/// Splits `text` into numbered parts of at most `part_chars` characters of code each. A code
/// that already fits comes back unchanged, as the only part. `None` if it would take more than
/// [`MAX_PARTS`] parts or `part_chars` is zero.
pub fn split_into_parts(text: &str, part_chars: usize) -> Option<Vec<String>> {
    if part_chars == 0 || !text.is_ascii() {
        return None;
    }
    if text.len() <= part_chars {
        return Some(vec![text.to_owned()]);
    }
    let n = text.len().div_ceil(part_chars);
    if n > MAX_PARTS {
        return None;
    }
    let id = code_id(text);
    Some(
        text.as_bytes()
            .chunks(part_chars)
            .enumerate()
            .map(|(i, chunk)| {
                // ASCII, so every byte boundary is a character boundary.
                let chunk = std::str::from_utf8(chunk).unwrap_or_default();
                format!("{PART_PREFIX}{id}_{}_{n}_{chunk}", i + 1)
            })
            .collect(),
    )
}

/// One part, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub id: String,
    /// 1-based.
    pub index: usize,
    pub count: usize,
    pub text: String,
}

/// Reads one `xcrpart1_` part. `None` for anything else.
pub fn parse_part(s: &str) -> Option<Part> {
    let rest = s.trim().strip_prefix(PART_PREFIX)?;
    let mut it = rest.splitn(4, '_');
    let id = it.next()?;
    let index: usize = it.next()?.parse().ok()?;
    let count: usize = it.next()?.parse().ok()?;
    let text = it.next()?;
    if id.len() != 8
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
        || index == 0
        || index > count
        || count > MAX_PARTS
        || text.is_empty()
    {
        return None;
    }
    Some(Part {
        id: id.to_ascii_lowercase(),
        index,
        count,
        text: text.to_owned(),
    })
}

/// Where joining parts stands after one more was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartProgress {
    /// Not a part: the scanned text is a whole code by itself.
    Whole(String),
    /// Still collecting: `have` of `count` parts so far.
    Partial { have: usize, count: usize },
    /// Every part arrived and they join into this code.
    Complete(String),
}

/// Collects the parts of one long code, in any order and with repeats (a camera sees each part
/// many times). Starts over when a part of a different code arrives.
#[derive(Clone, Debug, Default)]
pub struct PartCollector {
    id: String,
    parts: Vec<Option<String>>,
}

impl PartCollector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parts collected so far and how many the code has (`(0, 0)` before the first).
    pub fn progress(&self) -> (usize, usize) {
        (
            self.parts.iter().filter(|p| p.is_some()).count(),
            self.parts.len(),
        )
    }

    pub fn reset(&mut self) {
        self.id.clear();
        self.parts.clear();
    }

    /// Adds one scanned or pasted piece of text. Text that holds several parts (a gateway's text
    /// message batch, or parts pasted together) is read part by part.
    pub fn add(&mut self, scanned: &str) -> PartProgress {
        let pieces: Vec<&str> = scanned.split_whitespace().collect();
        if pieces.is_empty() || !pieces.iter().all(|p| p.starts_with(PART_PREFIX)) {
            return PartProgress::Whole(scanned.trim().to_owned());
        }
        let mut last = PartProgress::Partial { have: 0, count: 0 };
        for piece in pieces {
            last = self.add_one(piece);
            if matches!(last, PartProgress::Complete(_)) {
                return last;
            }
        }
        last
    }

    fn add_one(&mut self, piece: &str) -> PartProgress {
        let Some(part) = parse_part(piece) else {
            let (have, count) = self.progress();
            return PartProgress::Partial { have, count };
        };
        if part.id != self.id || part.count != self.parts.len() {
            self.id = part.id.clone();
            self.parts = vec![None; part.count];
        }
        self.parts[part.index - 1] = Some(part.text);
        let (have, count) = self.progress();
        if have < count {
            return PartProgress::Partial { have, count };
        }
        let joined: String = self.parts.iter().flatten().map(String::as_str).collect();
        if code_id(&joined) != self.id {
            // A damaged or foreign part: start again rather than return the wrong code.
            self.reset();
            return PartProgress::Partial { have: 0, count: 0 };
        }
        self.reset();
        PartProgress::Complete(joined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_join_in_any_order_with_repeats() {
        let code: String = b64url_encode(&(0..5_500u32).map(|i| i as u8).collect::<Vec<_>>());
        let parts = split_into_parts(&code, QR_PART_CHARS).unwrap();
        assert_eq!(parts.len(), code.len().div_ceil(QR_PART_CHARS));
        assert!(parts.iter().all(|p| p.len() <= QR_PART_CHARS + 30));
        let mut c = PartCollector::new();
        let mut order: Vec<usize> = (0..parts.len()).rev().collect();
        order.insert(2, 0);
        let mut done = None;
        for i in order {
            match c.add(&parts[i]) {
                PartProgress::Complete(s) => done = Some(s),
                PartProgress::Partial { count, .. } => assert_eq!(count, parts.len()),
                PartProgress::Whole(_) => panic!("a part read as a whole code"),
            }
        }
        assert_eq!(done.unwrap(), code);
    }

    #[test]
    fn short_codes_stay_whole_and_sms_parts_fit_one_message() {
        assert_eq!(
            split_into_parts("address:ab", 100).unwrap(),
            vec!["address:ab"]
        );
        let mut c = PartCollector::new();
        assert_eq!(
            c.add(" address:ab "),
            PartProgress::Whole("address:ab".into())
        );
        let code = "A".repeat(7_400);
        let parts = split_into_parts(&code, SMS_PART_CHARS).unwrap();
        assert!(parts.iter().all(|p| p.len() <= 160), "{}", parts[0].len());
        // A gateway may receive several parts in one message.
        let all = parts.join("\n");
        assert_eq!(c.add(&all), PartProgress::Complete(code));
    }

    #[test]
    fn a_changed_part_never_joins_into_a_different_code() {
        let code = "B".repeat(2_000);
        let mut parts = split_into_parts(&code, 500).unwrap();
        parts[1] = parts[1].replace("BBBB", "BBBC");
        let mut c = PartCollector::new();
        for p in &parts {
            assert!(!matches!(c.add(p), PartProgress::Complete(_)));
        }
        // Parts of another code start a fresh collection.
        let other = split_into_parts(&"C".repeat(2_000), 500).unwrap();
        assert!(matches!(
            c.add(&other[0]),
            PartProgress::Partial { have: 1, count: 4 }
        ));
        assert!(parse_part("xcrpart1_zzzzzzzz_1_2_x").is_none());
        assert!(parse_part("xcrpart1_0011aabb_3_2_x").is_none());
    }
}
