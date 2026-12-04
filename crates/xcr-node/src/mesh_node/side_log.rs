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

//! A small file of checksummed records beside the WAL, for what a node keeps for itself and
//! not for consensus: the receipts of contract operations it ran (`contract_receipts.bin`) and
//! the certified payments it re-serves to peers (`certified_commits.bin`). Nothing here is
//! part of the state; losing a file costs a client a lookup or a peer a resend, never money.
//!
//! Each record is its length (4 bytes), its body and the first 16 bytes of a domain-separated
//! hash of the body. Opening the file reads records until the first torn or corrupt one, drops
//! the rest and rewrites the file. Records are written as they come; a rewrite (to drop records
//! no longer needed) goes to a temporary file that then replaces the old one.

use super::*;

/// Longest record body accepted.
const MAX_SIDE_RECORD_BYTES: usize = 1024 * 1024;

/// An append-only file of records.
pub(super) struct SideLog {
    path: PathBuf,
    magic: [u8; 8],
    domain: &'static str,
    /// Records in the file now, live or not: the owner rewrites the file when too many of them
    /// are no longer needed.
    pub(super) records: usize,
}

fn check_of(domain: &str, body: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&domain_hash(domain, &[body]).as_bytes()[..16]);
    out
}

fn frame(domain: &str, body: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&check_of(domain, body));
}

impl SideLog {
    /// Opens the file at `path` and reads its records, in the order they were written.
    pub(super) fn open(
        path: PathBuf,
        magic: [u8; 8],
        domain: &'static str,
    ) -> (Self, Vec<Vec<u8>>) {
        let bytes = fs::read(&path).unwrap_or_default();
        let mut bodies = Vec::new();
        let mut kept = 0;
        if bytes.get(..magic.len()) == Some(&magic[..]) {
            let mut pos = magic.len();
            kept = pos;
            while let Some(len) = bytes
                .get(pos..pos + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                .filter(|len| *len <= MAX_SIDE_RECORD_BYTES)
            {
                let (Some(body), Some(check)) = (
                    bytes.get(pos + 4..pos + 4 + len),
                    bytes.get(pos + 4 + len..pos + 4 + len + 16),
                ) else {
                    break;
                };
                if check != check_of(domain, body) {
                    break;
                }
                bodies.push(body.to_vec());
                pos += 4 + len + 16;
                kept = pos;
            }
        }
        let mut log = Self {
            path,
            magic,
            domain,
            records: bodies.len(),
        };
        if kept != bytes.len() {
            // A torn or corrupt tail, or a file of another kind: keep what was read.
            log.rewrite(bodies.iter().map(Vec::as_slice));
        }
        (log, bodies)
    }

    /// Adds a record. A write that fails is dropped: the record is only lost on restart.
    pub(super) fn append(&mut self, body: &[u8]) {
        if body.len() > MAX_SIDE_RECORD_BYTES {
            return;
        }
        let mut out = Vec::with_capacity(body.len() + 28);
        let written = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| {
                if file.metadata()?.len() == 0 {
                    out.extend_from_slice(&self.magic);
                }
                frame(self.domain, body, &mut out);
                file.write_all(&out)
            });
        if written.is_ok() {
            self.records += 1;
        }
    }

    /// Replaces the file with these records.
    pub(super) fn rewrite<'a>(&mut self, bodies: impl Iterator<Item = &'a [u8]>) {
        let mut out = self.magic.to_vec();
        let mut count = 0;
        for body in bodies.filter(|b| b.len() <= MAX_SIDE_RECORD_BYTES) {
            frame(self.domain, body, &mut out);
            count += 1;
        }
        let tmp = self.path.with_extension("tmp");
        let done = fs::write(&tmp, &out).and_then(|()| fs::rename(&tmp, &self.path));
        if done.is_ok() {
            self.records = count;
        }
    }
}
