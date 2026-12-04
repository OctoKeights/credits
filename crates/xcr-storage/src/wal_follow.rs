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

//! **Following a node's log read-only**, for the shadow run of a new release
//! (`docs/UPGRADES.md` §12 item 2).
//!
//! A [`WalFollower`] replays another process's write-ahead log into a ledger of its own, then
//! picks up each record the node appends, without ever writing to the file. It reads only whole
//! frames whose check value verifies, so a frame still being written is read on a later poll.
//! When the node rewrites its log as a checkpoint (`compact_checkpoint`) or imports a snapshot,
//! the file is replaced: the follower notices that the last frame it read is no longer where it
//! was, and replays the new file from the start.

use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::wal_codec::{MAX_WAL_PAYLOAD_LEN, read_exact_or_torn, record_mac_16};
use crate::wal_record::{WAL_MAGIC, WalRecord};
use xcr_state::ledger_state::LedgerState;

/// Sequence number (8 bytes), payload length (4) and tag (1).
const FRAME_HEADER_BYTES: usize = 13;
/// The frame's check value, after the payload.
const FRAME_MAC_BYTES: usize = 16;

/// What one [`WalFollower::poll`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FollowPoll {
    /// The log had been replaced, so the ledger was emptied and replayed from the start.
    pub restarted: bool,
    /// Records applied in this poll.
    pub applied: u64,
}

/// A read-only follower of the write-ahead log at a path (see the module docs).
pub struct WalFollower {
    path: PathBuf,
    state: LedgerState,
    /// The end of the last whole frame read.
    offset: u64,
    next_seq: u64,
    /// The check value of the last frame read, which ends at `offset`.
    last_mac: Option<[u8; FRAME_MAC_BYTES]>,
}

impl WalFollower {
    /// A follower of the log at `path` that has read nothing yet.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            state: LedgerState::new(),
            offset: 0,
            next_seq: 1,
            last_mac: None,
        }
    }

    /// The ledger as the records read so far leave it.
    pub fn state(&self) -> &LedgerState {
        &self.state
    }

    fn restart(&mut self) {
        self.state = LedgerState::new();
        self.offset = 0;
        self.next_seq = 1;
        self.last_mac = None;
    }

    /// `true` when the frame read last is still where it was: the file was only appended to.
    fn same_file(&self, file: &mut File, len: u64) -> io::Result<bool> {
        let Some(mac) = self.last_mac else {
            return Ok(true);
        };
        if len < self.offset {
            return Ok(false);
        }
        let mut found = [0u8; FRAME_MAC_BYTES];
        file.seek(SeekFrom::Start(self.offset - FRAME_MAC_BYTES as u64))?;
        Ok(read_exact_or_torn(file, &mut found)? && found == mac)
    }

    /// Reads every whole frame the log holds past what was read before, and applies each record
    /// to the ledger. `before_apply` sees each record and the ledger just before the record is
    /// applied; an error from it stops the poll and is returned.
    ///
    /// # Errors
    ///
    /// An I/O error, a bad header, a frame that verifies but that this build cannot decode
    /// ([`io::ErrorKind::InvalidData`]), or an error from `before_apply`.
    pub fn poll(
        &mut self,
        mut before_apply: impl FnMut(u64, &WalRecord, &LedgerState) -> io::Result<()>,
    ) -> io::Result<FollowPoll> {
        let mut out = FollowPoll::default();
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        if !self.same_file(&mut file, len)? {
            self.restart();
            out.restarted = true;
        }
        if self.offset == 0 {
            if len < WAL_MAGIC.len() as u64 {
                return Ok(out);
            }
            let mut magic = [0u8; 8];
            file.seek(SeekFrom::Start(0))?;
            if !read_exact_or_torn(&mut file, &mut magic)? || magic != WAL_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid XCRWAL01 header magic",
                ));
            }
            self.offset = WAL_MAGIC.len() as u64;
        }
        file.seek(SeekFrom::Start(self.offset))?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut hdr = [0u8; FRAME_HEADER_BYTES];
        let mut mac = [0u8; FRAME_MAC_BYTES];
        let mut payload = Vec::with_capacity(512);
        let min_frame = (FRAME_HEADER_BYTES + FRAME_MAC_BYTES) as u64;
        while self.offset + min_frame <= len {
            if !read_exact_or_torn(&mut reader, &mut hdr)? {
                break;
            }
            let seq = u64::from_le_bytes(hdr[0..8].try_into().unwrap_or([0; 8]));
            let payload_len = u32::from_le_bytes(hdr[8..12].try_into().unwrap_or([0; 4])) as usize;
            let tag = hdr[12];
            if payload_len > MAX_WAL_PAYLOAD_LEN
                || self.offset + min_frame + payload_len as u64 > len
            {
                break;
            }
            payload.resize(payload_len, 0);
            if !read_exact_or_torn(&mut reader, &mut payload)?
                || !read_exact_or_torn(&mut reader, &mut mac)?
                || mac != record_mac_16(seq, tag, &payload)
            {
                // Not whole yet, or being written: read again on the next poll.
                break;
            }
            let Some(record) = WalRecord::decode(tag, &payload) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "WAL {} record seq {seq} (tag {tag}) cannot be read by this build",
                        self.path.display()
                    ),
                ));
            };
            before_apply(seq, &record, &self.state)?;
            self.state.apply_in_memory(record, true);
            self.offset += min_frame + payload_len as u64;
            self.next_seq = seq + 1;
            self.last_mac = Some(mac);
            out.applied += 1;
        }
        Ok(out)
    }

    /// The sequence number the next record is expected to carry.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::PersistentLedger;
    use xcr_types::{Amount, EpochId};

    fn settle(epoch: u64, minted: u64) -> WalRecord {
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(epoch),
            minted_emission: Amount::from_bits(minted),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        }
    }

    #[test]
    fn a_follower_reaches_the_same_state_as_the_node_and_survives_a_compaction() {
        let dir = std::env::temp_dir().join(format!("xcr_wal_follow_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credit.wal");
        let mut node = PersistentLedger::open(&path).unwrap();
        let mut follower = WalFollower::new(&path);

        node.append(settle(0, 100)).unwrap();
        node.append(WalRecord::OpenSeal {
            epoch: EpochId(1),
            time_unix: 60,
        })
        .unwrap();
        let mut seen = Vec::new();
        let first = follower
            .poll(|seq, r, _| {
                seen.push((seq, matches!(r, WalRecord::OpenSeal { .. })));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            first,
            FollowPoll {
                restarted: false,
                applied: 2
            }
        );
        assert_eq!(seen, vec![(1, false), (2, true)]);
        assert_eq!(
            follower.state().state_merkle_root(),
            node.state_merkle_root()
        );
        assert_eq!(follower.state().circulating_supply, node.circulating_supply);

        // Nothing new: nothing read.
        assert_eq!(follower.poll(|_, _, _| Ok(())).unwrap().applied, 0);

        // A record appended later is picked up.
        node.append(settle(1, 50)).unwrap();
        assert_eq!(follower.poll(|_, _, _| Ok(())).unwrap().applied, 1);
        assert_eq!(follower.state().circulating_supply.bits(), 150);

        // The node rewrites its log: the follower replays the new file from the start.
        node.compact_checkpoint().unwrap();
        node.append(settle(2, 25)).unwrap();
        let after = follower.poll(|_, _, _| Ok(())).unwrap();
        assert!(after.restarted);
        assert_eq!(follower.state().circulating_supply, node.circulating_supply);
        assert_eq!(
            follower.state().state_merkle_root(),
            node.state_merkle_root()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
