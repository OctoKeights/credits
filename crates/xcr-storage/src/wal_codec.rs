// SPDX-License-Identifier: Apache-2.0

//! Shared pieces of the log format: counts, lists, frame authentication and torn-write
//! detection.

use std::io;
use std::io::{Read, Write};
use std::path::Path;

use xcr_crypto::domain_hash;
use xcr_types::{Address, Amount, Hash32};

use crate::archival::TAG_ARCHIVE;
use crate::legacy_splits::TAG_UPSERT_LEGACY_STATE;
use crate::offline_allowances;
use crate::records::StoredOrder;
use crate::wal_record::{
    MAX_WAL_COLLECTION_ITEMS, TAG_KEEP_STEALTH_REMAINDER, TAG_RECORD_SPENT_NULLIFIERS,
    TAG_RETIRED_SHIELDED_POOL, TAG_UPSERT_CANCELLABLE_SEND, TAG_UPSERT_POCKET,
    TAG_UPSERT_VAULT_STATE, WalRecord,
};

#[inline]
pub(crate) const fn encoded_var_count_len(len: usize) -> usize {
    if len < 0xFF { 1 } else { 5 }
}

#[inline]
pub(crate) fn encode_var_count(out: &mut Vec<u8>, len: usize) {
    if len < 0xFF {
        out.push(len as u8);
    } else {
        out.push(0xFF);
        let n = u32::try_from(len).unwrap_or(u32::MAX);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

#[inline]
pub(crate) fn decode_var_count(
    bytes: &[u8],
    pos: &mut usize,
    item_bytes: usize,
    max_items: usize,
) -> Option<usize> {
    let first = *bytes.get(*pos)?;
    *pos += 1;
    let count = if first < 0xFF {
        first as usize
    } else {
        let end = pos.checked_add(4)?;
        let raw = u32::from_le_bytes(bytes.get(*pos..end)?.try_into().ok()?) as usize;
        if raw < 0xFF {
            return None;
        }
        *pos = end;
        raw
    };
    let needed = count.checked_mul(item_bytes)?;
    let rem = bytes.len().checked_sub(*pos)?;
    if count > max_items || needed > rem {
        return None;
    }
    Some(count)
}

pub(crate) fn encode_book_orders(out: &mut Vec<u8>, orders: &[StoredOrder]) {
    encode_var_count(out, orders.len());
    for o in orders {
        out.extend_from_slice(o.order_id.as_bytes());
        out.extend_from_slice(&o.seq_priority.to_le_bytes());
        out.extend_from_slice(o.maker.as_bytes());
        out.extend_from_slice(o.asset_id.as_bytes());
        out.push(o.is_sell_asset as u8);
        out.extend_from_slice(&o.remaining_units.to_le_bytes());
        out.extend_from_slice(&o.price_bits_per_unit.to_le_bytes());
        out.extend_from_slice(&o.escrowed_xcr.bits().to_le_bytes());
        out.push(o.closed as u8);
    }
}

pub(crate) fn decode_book_orders(bytes: &[u8], pos: &mut usize) -> Option<Vec<StoredOrder>> {
    let count = decode_var_count(bytes, pos, 130, MAX_WAL_COLLECTION_ITEMS)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let order_id = Hash32::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        *pos += 32;
        let seq_priority = read_u64(bytes, *pos)?;
        *pos += 8;
        let maker = Address::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        *pos += 32;
        let asset_id = Hash32::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        *pos += 32;
        let is_sell_asset = bytes[*pos] != 0;
        *pos += 1;
        let remaining_units = read_u64(bytes, *pos)?;
        *pos += 8;
        let price_bits_per_unit = read_u64(bytes, *pos)?;
        *pos += 8;
        let escrowed_xcr = Amount::from_bits(read_u64(bytes, *pos)?);
        *pos += 8;
        let closed = bytes[*pos] != 0;
        *pos += 1;
        if !closed && remaining_units > 0 && price_bits_per_unit == 0 {
            return None;
        }
        if !closed && !is_sell_asset && remaining_units.checked_mul(price_bits_per_unit).is_none() {
            return None;
        }
        out.push(StoredOrder {
            order_id,
            seq_priority,
            maker,
            asset_id,
            is_sell_asset,
            remaining_units,
            price_bits_per_unit,
            escrowed_xcr,
            closed,
        });
    }
    Some(out)
}

pub(crate) fn encode_asset_updates(out: &mut Vec<u8>, updates: &[(Address, Hash32, u64)]) {
    encode_var_count(out, updates.len());
    for (owner, aid, units) in updates {
        out.extend_from_slice(owner.as_bytes());
        out.extend_from_slice(aid.as_bytes());
        out.extend_from_slice(&units.to_le_bytes());
    }
}

pub(crate) fn decode_asset_updates(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<Vec<(Address, Hash32, u64)>> {
    let count = decode_var_count(bytes, pos, 72, MAX_WAL_COLLECTION_ITEMS)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let owner = Address::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        let aid = Hash32::from_bytes(bytes[*pos + 32..*pos + 64].try_into().ok()?);
        let units = read_u64(bytes, *pos + 64)?;
        out.push((owner, aid, units));
        *pos += 72;
    }
    Some(out)
}

pub(crate) fn encode_pocket_updates(out: &mut Vec<u8>, updates: &[(Address, Amount)]) {
    encode_var_count(out, updates.len());
    for (addr, bal) in updates {
        out.extend_from_slice(addr.as_bytes());
        out.extend_from_slice(&bal.bits().to_le_bytes());
    }
}

pub(crate) fn decode_pocket_updates(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<Vec<(Address, Amount)>> {
    let count = decode_var_count(bytes, pos, 40, MAX_WAL_COLLECTION_ITEMS)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let addr = Address::from_bytes(bytes[*pos..*pos + 32].try_into().ok()?);
        let bal = Amount::from_bits(read_u64(bytes, *pos + 32)?);
        out.push((addr, bal));
        *pos += 40;
    }
    Some(out)
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

#[inline]
pub(crate) fn decode_utf8_str(bytes: &[u8], offset: usize, len: usize) -> Option<String> {
    std::str::from_utf8(bytes.get(offset..offset + len)?)
        .ok()
        .map(str::to_owned)
}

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

pub(crate) fn record_mac_16(seq: u64, tag: u8, payload: &[u8]) -> [u8; 16] {
    let h = domain_hash(
        "XCR.STORAGE.WAL_MAC.V1",
        &[&seq.to_le_bytes(), &[tag], payload],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.0[..16]);
    out
}

pub(crate) const MAX_WAL_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Whether WAL record `tag` belonged to a kind of record that has been removed. Its number stays
/// reserved and is never given to a new record (`docs/UPGRADES.md` §8).
#[must_use]
pub const fn is_retired_wal_tag(tag: u8) -> bool {
    tag == TAG_RETIRED_SHIELDED_POOL
}

/// Whether this build has a decoder for WAL record `tag`. Tags are assigned in sequence, so this
/// is the range from the first tag to the newest one, less the retired ones; extend it when a tag
/// is added.
pub(crate) const fn is_known_wal_tag(tag: u8) -> bool {
    (matches!(tag, TAG_UPSERT_POCKET..=TAG_RECORD_SPENT_NULLIFIERS) && !is_retired_wal_tag(tag))
        || matches!(tag, 32..=34)
        || tag == offline_allowances::TAG_UPSERT_OFFLINE_ALLOWANCE
        || tag == TAG_UPSERT_CANCELLABLE_SEND
        || tag == TAG_UPSERT_LEGACY_STATE
        || tag == TAG_UPSERT_VAULT_STATE
        || tag == TAG_KEEP_STEALTH_REMAINDER
        || tag == TAG_ARCHIVE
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
    rec.encode_frame_into(seq, buf);
    writer.write_all(buf)
}
