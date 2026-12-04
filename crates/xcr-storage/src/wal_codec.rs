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

//! The log file's frame around each record: writing a frame, reading one back, and telling a
//! torn write from damage. The record format itself is `xcr_state`.

use std::io;
use std::io::{Read, Write};
use std::path::Path;

use crate::wal_record::WalRecord;

pub use xcr_state::wal_codec::*;

pub(crate) fn read_exact_or_torn(reader: &mut impl Read, mut dst: &mut [u8]) -> io::Result<bool> {
    while !dst.is_empty() {
        match reader.read(dst) {
            Ok(0) => return Ok(false),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// The error for a WAL frame whose MAC verifies but which this build cannot decode. Such a frame
/// was written whole, so it is never treated as a torn tail.
pub(crate) fn undecodable_wal_frame(wal_path: &Path, offset: u64, seq: u64, tag: u8) -> io::Error {
    let msg = if is_retired_wal_tag(tag) {
        format!(
            "WAL {} holds a record of a retired kind (seq {seq}, tag {tag}, byte offset {offset}): \
             the original RingCT shielded pool, which this version of Credits no longer has. The \
             practice network restarted without it, so this node's data folder must be reset: \
             validators run `XCR_RESET=1 scripts/redeploy-testnet-node.sh`; on other nodes, move \
             the data folder aside and start again. The file has been left untouched",
            wal_path.display()
        )
    } else if is_known_wal_tag(tag) {
        format!(
            "WAL {} holds an intact record (seq {seq}, tag {tag}, byte offset {offset}) whose \
             MAC verifies but whose payload does not decode; the file has been left untouched. \
             It may have been written by a newer version of Credits that changed this record, \
             in which case upgrade this node; otherwise the WAL is damaged",
            wal_path.display()
        )
    } else {
        format!(
            "WAL {} holds a record with unknown tag {tag} (seq {seq}, byte offset {offset}): it \
             was written by a newer version of Credits. Upgrade this node to that version or \
             later; the file has been left untouched",
            wal_path.display()
        )
    };
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) fn write_buffered_frame<W: Write>(
    writer: &mut W,
    buf: &mut Vec<u8>,
    seq: u64,
    rec: &WalRecord,
) -> io::Result<()> {
    buf.clear();
    rec.encode_frame_into(seq, buf)?;
    writer.write_all(buf)
}

/// Writing a record as a log frame.
pub trait WalFrame {
    /// Appends the record's WAL frame (sequence number, length, tag, payload, MAC) to `buf`.
    ///
    /// A frame is only ever written if this build can read it back: the payload must be within
    /// the size replay accepts and must decode to this same record. Otherwise nothing is
    /// appended and the error names the record. Without this check a record with, say, a text
    /// longer than its field allows would be written with a valid MAC and then stop the node at
    /// its next start as an intact record that does not decode, and a payload over the size
    /// limit would be taken for a torn tail and cut off together with everything after it.
    fn encode_frame_into(&self, seq: u64, buf: &mut Vec<u8>) -> io::Result<()>;
}

impl WalFrame for WalRecord {
    fn encode_frame_into(&self, seq: u64, buf: &mut Vec<u8>) -> io::Result<()> {
        let frame_start = buf.len();
        buf.reserve(29 + self.payload_size_hint());
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&[0u8; 5]); // placeholder: 4B payload_len + 1B tag
        let payload_start = buf.len();
        let tag = self.encode_payload_into(buf);
        let payload = &buf[payload_start..];
        let refusal = if payload.len() > MAX_WAL_PAYLOAD_LEN {
            Some("its payload is larger than a WAL record may be")
        } else if Self::decode(tag, payload).as_ref() != Some(self) {
            Some("it holds a value its stored form has no room for, so it could not be read back")
        } else {
            None
        };
        if let Some(why) = refusal {
            let payload_len = payload.len();
            buf.truncate(frame_start);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write WAL record seq {seq} (tag {tag}, {payload_len} payload \
                     bytes): {why}; nothing was written"
                ),
            ));
        }
        let payload_len = (buf.len() - payload_start) as u32; // <= MAX_WAL_PAYLOAD_LEN
        buf[frame_start + 8..frame_start + 12].copy_from_slice(&payload_len.to_le_bytes());
        buf[frame_start + 12] = tag;
        let mac = record_mac_16(seq, tag, &buf[payload_start..]);
        buf.extend_from_slice(&mac);
        Ok(())
    }
}
