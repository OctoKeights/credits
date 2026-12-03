// SPDX-License-Identifier: Apache-2.0

//! Bounded readers and writers for the fields RPC messages are built from.

use xcr_crypto::{
    HYBRID_SIGNATURE_WITH_KEY_BYTES, PublicKey, STEALTH_KEM_CT_BYTES, SignatureScheme,
};
use xcr_types::Hash32;

/// Account signatures are length-prefixed: 65 bytes for Schnorr keys, 3,375 or 5,359 bytes for
/// hybrid Schnorr + ML-DSA-65 keys (`docs/QUANTUM_READINESS.md` item 6).
pub(crate) fn take_account_sig(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    take_bytes_bounded(bytes, pos, HYBRID_SIGNATURE_WITH_KEY_BYTES)
}

/// A stealth output's ML-KEM-768 ciphertext: exactly `STEALTH_KEM_CT_BYTES`.
pub(crate) fn take_kem_ciphertext(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    take_bytes_bounded(bytes, pos, STEALTH_KEM_CT_BYTES)
        .filter(|ct| ct.len() == STEALTH_KEM_CT_BYTES)
}

/// Largest quantum-safe pool transaction carried by RPC (a 53 KB proof plus notes and a
/// deposit signature fit comfortably).
pub const MAX_PQ_POOL_TX_BYTES: usize = 100 * 1024;
/// Notes per `PqPoolNotes` page (about 1.6 KB each, so a page stays near 40 KB).
pub const PQ_POOL_NOTES_PER_PAGE: usize = 64;
/// Most bytes of notes in one page (a note is about 1.2 KB). Pages are fragmented by the
/// transport, which carries up to 128 KiB.
pub const PQ_POOL_PAGE_BYTES: usize = 96 * 1024;
/// Largest encrypted note on the wire.
pub const MAX_PQ_NOTE_WIRE_BYTES: usize = 4096;
/// Most nullifiers per `CheckPqNullifiers` query.
pub const MAX_PQ_NULLIFIER_QUERY: usize = 64;
/// Most limited keys per `GetLimitedKeyStates` query.
pub const MAX_LIMITED_KEY_QUERY: usize = 64;
/// Most pending cancellable sends in one `CancellableSends` reply.
pub const MAX_CANCELLABLE_SENDS_REPLY: usize = 64;
/// Most peers one [`NodeRpcResponse::Peers`] carries: enough for a wallet's introductions, small
/// enough for one datagram.
pub const MAX_PEERS_IN_REPLY: usize = 32;
/// Largest encoded limited-key grant: 230 bytes of fields plus the owner's signature, which is
/// up to 5,359 bytes for a hybrid account. (This was 360, which only fit Schnorr owners, so
/// every spend or revoke of a key issued by a hybrid wallet was refused as malformed.)
pub const MAX_LIMITED_KEY_GRANT_BYTES: usize = 230 + HYBRID_SIGNATURE_WITH_KEY_BYTES;

pub(crate) fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

pub(crate) fn push_pubkey(out: &mut Vec<u8>, pk: &PublicKey) {
    out.push(pk.scheme as u8);
    out.extend_from_slice(pk.merkle_root.as_bytes());
}

pub(crate) fn take_pubkey(bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
    let scheme = SignatureScheme::from_u8(*bytes.get(*pos)?)?;
    *pos += 1;
    let merkle_root = Hash32::from_bytes(take32(bytes, pos)?);
    Some(PublicKey {
        scheme,
        merkle_root,
    })
}

pub(crate) fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let slice = bytes.get(*pos..*pos + 32)?;
    *pos += 32;
    slice.try_into().ok()
}

pub(crate) fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let slice = bytes.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

pub(crate) fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

pub(crate) fn take_bytes_bounded(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<Vec<u8>> {
    let len_slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    let len = u32::from_le_bytes(len_slice.try_into().ok()?) as usize;
    if len > max_len {
        return None;
    }
    let end = pos.checked_add(len)?;
    let data = bytes.get(*pos..end)?.to_vec();
    *pos = end;
    Some(data)
}

pub(crate) fn take_str_bounded(bytes: &[u8], pos: &mut usize, max_len: usize) -> Option<String> {
    let len_slice = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    let len = u32::from_le_bytes(len_slice.try_into().ok()?) as usize;
    if len > max_len {
        return None;
    }
    let end = pos.checked_add(len)?;
    let s = std::str::from_utf8(bytes.get(*pos..end)?).ok()?.to_owned();
    *pos = end;
    Some(s)
}
