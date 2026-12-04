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

//! Telling a torn tail from damage in the middle of the log.
//!
//! A power cut can only leave the end of the log half-written: every record before the last
//! `sync_data` was on the disk whole. So when replay meets a frame that fails its check, it looks
//! for an intact frame after it. If there is none, the bad bytes are a torn tail and are cut off
//! (`docs/SECURITY.md`, "Power loss or torn WAL writes"). If an intact frame follows, the log was
//! damaged in the middle, by bit rot, a bad disk or another program. Cutting there would throw
//! away every good record after the damage without a word, so the node stops instead, leaves the
//! file as it is and says how to recover: restore a backup, or run `xcr-node repair-wal`, which
//! keeps a copy of the damaged file and only then cuts the log at the damage
//! ([`cut_wal_at_damage`]).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::wal_codec::{MAX_WAL_PAYLOAD_LEN, read_exact_or_torn, record_mac_16};
use crate::wal_record::WAL_MAGIC;
use crate::wal_scrub;

/// Sequence number (8 bytes), payload length (4) and tag (1).
const FRAME_HEADER_BYTES: usize = 13;
/// The frame's check value, after the payload.
const FRAME_MAC_BYTES: usize = 16;
/// The smallest whole frame: a header, an empty payload and a check value.
const MIN_FRAME_BYTES: u64 = (FRAME_HEADER_BYTES + FRAME_MAC_BYTES) as u64;
/// How much of the log the search for an intact frame reads at a time.
const SCAN_WINDOW_BYTES: usize = 1 << 20;

/// One verified frame, handed to the caller of [`walk_wal`] in log order.
pub(crate) struct ReplayFrame<'a> {
    /// Byte offset of the frame in the file.
    pub offset: u64,
    pub seq: u64,
    pub tag: u8,
    pub payload: &'a [u8],
}

/// How far [`walk_wal`] got.
pub(crate) struct WalWalk {
    /// The end of the last verified frame. Bytes after it are a torn tail unless
    /// [`Self::damage`] is set.
    pub valid_end: u64,
    /// Set when a frame fails its check and an intact frame follows it.
    pub damage: Option<WalDamage>,
}

/// Damage in the middle of the log: a frame that fails its check, with an intact frame after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalDamage {
    /// Byte offset where the first frame that fails its check starts. Every frame before it
    /// verified.
    pub offset: u64,
    /// The sequence number the damaged frame should have had.
    pub expected_seq: u64,
    /// Byte offset of the first intact frame after the damage.
    pub intact_offset: u64,
    /// That frame's sequence number.
    pub intact_seq: u64,
    /// The length of the log file.
    pub file_len: u64,
}

impl WalDamage {
    /// The error that stops a node opening a log damaged in the middle.
    pub(crate) fn into_error(self, wal_path: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "WAL {path} is damaged in the middle: the record at byte offset {offset} (seq \
                 {expected}) fails its check, but an intact record (seq {intact_seq}) follows at \
                 byte offset {intact_offset}. A power cut only ever damages the end of the log, \
                 so this is damage to data already on the disk, and the {lost} bytes after it are \
                 not cut off. The file has been left untouched. Restore the data folder from a \
                 backup, or run `xcr-node repair-wal --data-dir <folder>`: it keeps a copy of \
                 the damaged file next to it, then cuts the log at byte offset {offset}, and the \
                 node catches up on the records after it from its peers",
                path = wal_path.display(),
                offset = self.offset,
                expected = self.expected_seq,
                intact_seq = self.intact_seq,
                intact_offset = self.intact_offset,
                lost = self.file_len - self.offset,
            ),
        )
    }
}

/// What [`cut_wal_at_damage`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalDamageCut {
    /// Where the log was damaged.
    pub damage: WalDamage,
    /// The copy of the whole damaged file, made before the cut.
    pub damaged_copy: PathBuf,
    /// How many bytes were cut off the end of the log.
    pub bytes_cut: u64,
}

/// Reads the log in `file` from its start, checks the header and every frame's check value, and
/// hands each verified frame to `on_frame` in order. An error from `on_frame` stops the walk and
/// is returned. Stops at the first frame that fails its check, or at the end of the file.
pub(crate) fn walk_wal(
    file: &File,
    file_len: u64,
    mut on_frame: impl FnMut(ReplayFrame<'_>) -> io::Result<()>,
) -> io::Result<WalWalk> {
    let mut handle = file.try_clone()?;
    handle.seek(SeekFrom::Start(0))?;
    let mut reader = BufReader::with_capacity(64 * 1024, &mut handle);
    let mut magic = [0u8; 8];
    if !read_exact_or_torn(&mut reader, &mut magic)? || magic != WAL_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid XCRWAL01 header magic",
        ));
    }

    let mut offset = WAL_MAGIC.len() as u64;
    let mut next_seq = 1u64;
    let mut hdr = [0u8; FRAME_HEADER_BYTES];
    let mut mac = [0u8; FRAME_MAC_BYTES];
    let mut payload: Vec<u8> = Vec::with_capacity(512);
    while offset < file_len {
        if offset.saturating_add(MIN_FRAME_BYTES) > file_len {
            // Too few bytes left for any frame, so none can follow: a torn tail.
            break;
        }
        if !read_exact_or_torn(&mut reader, &mut hdr)? {
            break;
        }
        let (seq, payload_len, tag) = parse_header(&hdr);
        let fits = payload_len <= MAX_WAL_PAYLOAD_LEN
            && offset.saturating_add(MIN_FRAME_BYTES + payload_len as u64) <= file_len;
        // A frame whose sequence is not the next one is not this log's next record, even
        // when its check value matches: a copy of an earlier frame, or a frame moved
        // here, would otherwise be applied again.
        let verified = fits && seq == next_seq && {
            payload.resize(payload_len, 0);
            read_exact_or_torn(&mut reader, &mut payload)?
                && read_exact_or_torn(&mut reader, &mut mac)?
                && mac == record_mac_16(seq, tag, &payload)
        };
        if !verified {
            let damage = find_intact_frame(file, offset + 1, file_len, next_seq)?.map(
                |(intact_offset, intact_seq)| WalDamage {
                    offset,
                    expected_seq: next_seq,
                    intact_offset,
                    intact_seq,
                    file_len,
                },
            );
            return Ok(WalWalk {
                valid_end: offset,
                damage,
            });
        }
        on_frame(ReplayFrame {
            offset,
            seq,
            tag,
            payload: &payload,
        })?;
        next_seq = seq.saturating_add(1);
        offset += MIN_FRAME_BYTES + payload_len as u64;
    }
    Ok(WalWalk {
        valid_end: offset,
        damage: None,
    })
}

fn parse_header(hdr: &[u8]) -> (u64, usize, u8) {
    let seq = u64::from_le_bytes(hdr[0..8].try_into().expect("8 bytes"));
    let payload_len = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes")) as usize;
    (seq, payload_len, hdr[12])
}

/// Looks for an intact frame starting at or after byte `from`: one whose sequence number could
/// come after `min_seq - 1`, which fits in the file, and whose check value verifies. Returns its
/// offset and sequence number.
///
/// Every byte offset is tried, since the damage may have changed a length and so hidden where the
/// next frame starts. Only an offset whose header passes the cheap tests is read in full and
/// hashed, so random or zeroed bytes cost one header test per byte.
fn find_intact_frame(
    file: &File,
    from: u64,
    file_len: u64,
    min_seq: u64,
) -> io::Result<Option<(u64, u64)>> {
    if from >= file_len {
        return Ok(None);
    }
    // Every frame takes at least MIN_FRAME_BYTES, so no later frame can number past this.
    let max_seq = min_seq.saturating_add((file_len - from) / MIN_FRAME_BYTES);
    let mut window = file.try_clone()?;
    window.seek(SeekFrom::Start(from))?;
    let mut frames = file.try_clone()?;

    let mut buf: Vec<u8> = Vec::with_capacity(SCAN_WINDOW_BYTES + FRAME_HEADER_BYTES);
    let mut base = from; // file offset of buf[0]
    let mut chunk = vec![0u8; SCAN_WINDOW_BYTES];
    let mut payload: Vec<u8> = Vec::new();
    let mut mac = [0u8; FRAME_MAC_BYTES];
    loop {
        let n = loop {
            match window.read(&mut chunk) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        buf.extend_from_slice(&chunk[..n]);
        let at_end = n == 0;
        let mut i = 0usize;
        while i + FRAME_HEADER_BYTES <= buf.len() {
            let offset = base + i as u64;
            if offset.saturating_add(MIN_FRAME_BYTES) > file_len {
                return Ok(None);
            }
            let (seq, payload_len, tag) = parse_header(&buf[i..i + FRAME_HEADER_BYTES]);
            if (min_seq..=max_seq).contains(&seq)
                && payload_len <= MAX_WAL_PAYLOAD_LEN
                && offset.saturating_add(MIN_FRAME_BYTES + payload_len as u64) <= file_len
            {
                frames.seek(SeekFrom::Start(offset + FRAME_HEADER_BYTES as u64))?;
                payload.resize(payload_len, 0);
                frames.read_exact(&mut payload)?;
                frames.read_exact(&mut mac)?;
                if mac == record_mac_16(seq, tag, &payload) {
                    return Ok(Some((offset, seq)));
                }
            }
            i += 1;
        }
        if at_end {
            return Ok(None);
        }
        // Keep the bytes that could still start a header once the next window is read.
        buf.drain(..i);
        base += i as u64;
    }
}

/// Repairs a log damaged in the middle, for an operator who has chosen to lose the records
/// after the damage (a node catches up on them from its peers).
///
/// First lets the parity sidecar heal what it can ([`wal_scrub::verify_and_heal_wal_file`]).
/// If the log is still damaged in the middle, copies the whole file to
/// `<wal_path>.damaged-<unix seconds>` and syncs the copy, and only then cuts the log at the
/// damage. Returns `None`, changing nothing, when the log has no damage in the middle; a torn
/// tail is left for [`crate::PersistentLedger::open`] to cut as usual.
///
/// # Errors
///
/// I/O errors, and [`io::ErrorKind::InvalidData`] for a file that is not a WAL.
pub fn cut_wal_at_damage(wal_path: &Path) -> io::Result<Option<WalDamageCut>> {
    let _ = wal_scrub::verify_and_heal_wal_file(wal_path);
    let file = OpenOptions::new().read(true).write(true).open(wal_path)?;
    let file_len = file.metadata()?.len();
    let walk = walk_wal(&file, file_len, |_| Ok(()))?;
    let Some(damage) = walk.damage else {
        return Ok(None);
    };

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut name = wal_path.as_os_str().to_os_string();
    name.push(format!(".damaged-{stamp}"));
    let damaged_copy = PathBuf::from(name);
    if damaged_copy.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists; try again in a second",
                damaged_copy.display()
            ),
        ));
    }
    fs::copy(wal_path, &damaged_copy)?;
    // Opened for writing: Windows only flushes a file through a handle that may write it.
    OpenOptions::new()
        .write(true)
        .open(&damaged_copy)?
        .sync_all()?;
    xcr_durable_fs::sync_parent_dir(&damaged_copy)?;

    file.set_len(damage.offset)?;
    file.sync_data()?;
    Ok(Some(WalDamageCut {
        bytes_cut: file_len - damage.offset,
        damaged_copy,
        damage,
    }))
}
