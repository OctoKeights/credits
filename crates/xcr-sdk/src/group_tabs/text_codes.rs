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

//! How names, memos and codes are cleaned, written and read.

use super::*;

/// A name or memo as stored: trimmed, non-empty unless `allow_empty`, at most `max` bytes and
/// free of control characters (so it stays on one line wherever it's shown).
pub(super) fn clean_text(text: &str, max: usize, allow_empty: bool) -> Option<String> {
    let t = text.trim();
    let ok = t.len() <= max && (allow_empty || !t.is_empty()) && !t.chars().any(char::is_control);
    ok.then(|| t.to_owned())
}

/// Whether `text` is already in the form [`clean_text`] returns.
pub(super) fn is_clean(text: &str, max: usize, allow_empty: bool) -> bool {
    clean_text(text, max, allow_empty).as_deref() == Some(text)
}

pub(super) fn put_str8(out: &mut Vec<u8>, s: &str) {
    // Every caller has checked the length against a limit below 256.
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

pub(super) fn put_bytes16(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
}

pub(super) fn put_bytes32(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

pub(super) struct Reader<'a> {
    pub(super) raw: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }

    pub(super) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.raw.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    pub(super) fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(super) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.arr()?))
    }

    pub(super) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr()?))
    }

    pub(super) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.arr()?))
    }

    pub(super) fn address(&mut self) -> Option<Address> {
        Some(Address::from_bytes(self.arr()?))
    }

    pub(super) fn hash(&mut self) -> Option<Hash32> {
        Some(Hash32::from_bytes(self.arr()?))
    }

    pub(super) fn str8(&mut self) -> Option<String> {
        let n = usize::from(self.u8()?);
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }

    pub(super) fn bytes16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    pub(super) fn bytes32(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }

    pub(super) fn done(&self) -> bool {
        self.pos == self.raw.len()
    }
}

pub(super) fn code_body<'a>(code: &'a str, prefix: &str) -> Result<Vec<u8>, TabError> {
    let body: &'a str = code.trim().strip_prefix(prefix).ok_or(TabError::BadCode)?;
    b64url_decode(body).ok_or(TabError::BadCode)
}

/// Splits a long group tab code into numbered `xcrpart1_` parts of at most `part_chars`
/// characters of code each ([`crate::text_parts::QR_PART_CHARS`] for QR codes,
/// [`crate::text_parts::SMS_PART_CHARS`] for text messages). `None` if it would take more than
/// [`crate::text_parts::MAX_PARTS`] parts.
pub fn code_parts(code: &str, part_chars: usize) -> Option<Vec<String>> {
    split_into_parts(code, part_chars)
}

/// Reads pasted or scanned text holding whole codes, `xcrpart1_` parts of codes, or both,
/// separated by whitespace, and returns the whole codes in the order they completed. Parts of
/// a code that never completes are left out.
pub fn join_code_parts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut collector = PartCollector::new();
    for piece in text.split_whitespace() {
        if !piece.starts_with(PART_PREFIX) {
            out.push(piece.to_owned());
        } else if let PartProgress::Complete(code) = collector.add(piece) {
            out.push(code);
            collector.reset();
        }
    }
    out
}

/// Reads an address as full hex, with or without `xcr1_`.
pub(super) fn parse_address(text: &str) -> Option<Address> {
    let t = text.trim();
    let raw = t.strip_prefix("xcr1_").unwrap_or(t);
    crate::hex::hex_decode_array::<32>(raw).map(Address::from_bytes)
}
