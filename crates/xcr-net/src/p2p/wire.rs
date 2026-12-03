// SPDX-License-Identifier: Apache-2.0

//! Shared field encoders and decoders for P2P messages: shares, fast payments, seal contents, Bitcoin header chains and byte strings.

use super::*;

/// Wire size of a Bitcoin header chain: a `u16` count and 80 bytes per header.
pub(crate) fn btc_header_chain_encoded_len(headers: &[[u8; 80]]) -> usize {
    2 + headers.len() * BITCOIN_HEADER_BYTES
}

/// Writes a Bitcoin header chain as a `u16` little-endian count followed by the headers. Shared
/// by P2P `AnnounceGenesisProof` (`tag 27`) and RPC `UnlockGenesisWithHeaders` (`tag 190`).
pub(crate) fn encode_btc_header_chain(headers: &[[u8; 80]], out: &mut Vec<u8>) {
    out.extend_from_slice(&(headers.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
    for hdr in headers.iter().take(usize::from(u16::MAX)) {
        out.extend_from_slice(hdr);
    }
}

/// Reads a Bitcoin header chain written by [`encode_btc_header_chain`]. `None` when the count is
/// outside [`MIN_GENESIS_CHAIN_HEADERS`]`..=`[`MAX_GENESIS_CHAIN_HEADERS`] or the bytes that
/// follow are fewer than the count claims; nothing is allocated before both checks pass. The
/// old two-header form (160 bytes, no count) never decodes.
pub(crate) fn decode_btc_header_chain(bytes: &[u8], pos: &mut usize) -> Option<Vec<[u8; 80]>> {
    let raw = bytes.get(*pos..pos.checked_add(2)?)?;
    let count = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&count) {
        return None;
    }
    let start = *pos + 2;
    let body = bytes.get(start..start.checked_add(count * BITCOIN_HEADER_BYTES)?)?;
    let (headers, _) = body.as_chunks::<80>();
    *pos = start + body.len();
    Some(headers.to_vec())
}

#[inline]
pub(super) const fn socket_addr_encoded_len(addr: &SocketAddr) -> usize {
    match addr {
        SocketAddr::V4(_) => 7,
        SocketAddr::V6(_) => 19,
    }
}

#[inline]
pub(super) const fn work_encoded_len(share: &ComputeShare) -> usize {
    // A reward address (work tags 6 and 7) follows the work. `EdgeRelay` and earn-only work
    // can't carry one.
    let reward = if share.reward.is_some() { 32 } else { 0 };
    match share.work {
        WorkProof::CpuVm { .. } => 1 + 8 + 32 + reward,
        WorkProof::RecursiveZkState { .. } => 1 + 4 + 8 + 32 + 32 + reward,
        WorkProof::EdgeRelay { .. } => 1 + 4 + 32,
        WorkProof::EarnOnlyCpu { .. } => 1 + 8 + 32,
    }
}

#[inline]
pub(super) fn share_encoded_len(share: &ComputeShare) -> usize {
    32 + 8 + 32 + 4 + share.parents.len() * 32 + 8 + 4 + work_encoded_len(share)
}

#[inline]
pub(super) fn fast_tx_encoded_len(tx: &Transaction) -> usize {
    let has_null = matches!(
        &tx.kind,
        TransactionKind::FastTransfer {
            innocence_nullifier: Some(_),
            ..
        }
    );
    32 * 4 + 1 + 8 * 3 + 1 + if has_null { 32 } else { 0 } + 4 + tx.signature_bytes.len()
}

/// `time (8) ‖ settled fees (8) ‖ share count (4) ‖ shares`, each share followed by its
/// author's key and its reward key.
pub(super) fn encode_seal_contents(
    time_unix: u64,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(&time_unix.to_le_bytes());
    out.extend_from_slice(&settled_fees.bits().to_le_bytes());
    out.extend_from_slice(&(shares.len() as u32).to_le_bytes());
    for (sh, val_pk, rew_pk) in shares {
        encode_share(sh, out);
        encode_pubkey(val_pk, out);
        encode_pubkey(rew_pk, out);
    }
}

/// `count (4) ‖ ids`, 32 bytes each.
pub(super) fn encode_op_ids(ids: &[Hash32], out: &mut Vec<u8>) {
    out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    for id in ids {
        out.extend_from_slice(id.as_bytes());
    }
}

/// At most `max` ids, none of them twice: a seal runs an operation once.
pub(super) fn decode_op_ids(bytes: &[u8], pos: &mut usize, max: usize) -> Option<Vec<Hash32>> {
    let count = take_u32(bytes, pos)? as usize;
    if count > max || count > bytes.get(*pos..)?.len() / 32 {
        return None;
    }
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let id = Hash32::from_bytes(take32(bytes, pos)?);
        if ids.contains(&id) {
            return None;
        }
        ids.push(id);
    }
    Some(ids)
}

#[allow(clippy::type_complexity)]
pub(super) fn decode_seal_contents(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<(u64, Amount, Vec<(ComputeShare, PublicKey, PublicKey)>)> {
    let time_unix = take_u64(bytes, pos)?;
    let settled_fees = Amount::from_bits(take_u64(bytes, pos)?);
    let sh_count = take_u32(bytes, pos)? as usize;
    let rem = bytes.get(*pos..)?;
    if sh_count > MAX_EPOCH_SEAL_SHARES || sh_count > rem.len() / MIN_SHARE_TUPLE_WIRE_BYTES {
        return None;
    }
    let start = *pos;
    let mut shares = Vec::with_capacity(sh_count);
    for _ in 0..sh_count {
        let sh = decode_share(bytes, pos)?;
        let val_pk = decode_pubkey(bytes, pos)?;
        let rew_pk = decode_pubkey(bytes, pos)?;
        shares.push((sh, val_pk, rew_pk));
    }
    (*pos - start <= MAX_SEAL_SHARES_WIRE_BYTES).then_some((time_unix, settled_fees, shares))
}

pub(super) fn encode_pubkey(pk: &PublicKey, out: &mut Vec<u8>) {
    out.push(pk.scheme as u8);
    out.extend_from_slice(pk.merkle_root.as_bytes());
}

pub(super) fn decode_pubkey(bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
    let scheme = SignatureScheme::from_u8(*bytes.get(*pos)?)?;
    *pos += 1;
    let merkle_root = Hash32::from_bytes(take32(bytes, pos)?);
    Some(PublicKey {
        scheme,
        merkle_root,
    })
}

pub(super) fn encode_share(share: &ComputeShare, out: &mut Vec<u8>) {
    out.extend_from_slice(share.id.as_bytes());
    out.extend_from_slice(&share.epoch.0.to_le_bytes());
    out.extend_from_slice(share.author.as_bytes());
    out.extend_from_slice(&(share.parents.len() as u32).to_le_bytes());
    for p in &share.parents {
        out.extend_from_slice(p.as_bytes());
    }
    out.extend_from_slice(&share.verified_weight.to_le_bytes());
    out.extend_from_slice(&share.signal_bits.to_le_bytes());
    match &share.work {
        // Work committing to a reward address has tags of its own (6 and 7), followed by it.
        WorkProof::CpuVm { nonce, digest } => {
            out.push(if share.reward.is_some() { 6 } else { 1 });
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        WorkProof::RecursiveZkState {
            verified_tx_count,
            zk_nonce,
            state_root,
            proof_digest,
        } => {
            out.push(if share.reward.is_some() { 7 } else { 4 });
            out.extend_from_slice(&verified_tx_count.to_le_bytes());
            out.extend_from_slice(&zk_nonce.to_le_bytes());
            out.extend_from_slice(state_root.as_bytes());
            out.extend_from_slice(proof_digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        // Relay work can't commit to a reward address, so a relay share naming one is refused by
        // every validator and never gossiped; it has no wire form.
        WorkProof::EdgeRelay {
            relayed_packets,
            receipt_root,
        } => {
            out.push(3);
            out.extend_from_slice(&relayed_packets.to_le_bytes());
            out.extend_from_slice(receipt_root.as_bytes());
        }
        WorkProof::EarnOnlyCpu { nonce, digest } => {
            out.push(5);
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
        }
    }
}

pub(super) fn decode_share(bytes: &[u8], pos: &mut usize) -> Option<ComputeShare> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let epoch = EpochId(take_u64(bytes, pos)?);
    let author = Address::from_bytes(take32(bytes, pos)?);
    let p_count = take_u32(bytes, pos)? as usize;
    let rem = bytes.get(*pos..)?;
    if p_count > rem.len() / HASH32_WIRE_BYTES {
        return None;
    }
    let mut parents = Vec::with_capacity(p_count.min(32).min(rem.len() / HASH32_WIRE_BYTES));
    for _ in 0..p_count {
        parents.push(Hash32::from_bytes(take32(bytes, pos)?));
    }
    let verified_weight = take_u64(bytes, pos)?;
    let signal_bits = take_u32(bytes, pos)?;
    let w_tag = *bytes.get(*pos)?;
    *pos += 1;
    let mut reward = None;
    let work = match w_tag {
        1 => WorkProof::CpuVm {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        2 => WorkProof::RecursiveZkState {
            verified_tx_count: take_u32(bytes, pos)?,
            zk_nonce: 0,
            state_root: Hash32::from_bytes(take32(bytes, pos)?),
            proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        3 => WorkProof::EdgeRelay {
            relayed_packets: take_u32(bytes, pos)?,
            receipt_root: Hash32::from_bytes(take32(bytes, pos)?),
        },
        4 => WorkProof::RecursiveZkState {
            verified_tx_count: take_u32(bytes, pos)?,
            zk_nonce: take_u64(bytes, pos)?,
            state_root: Hash32::from_bytes(take32(bytes, pos)?),
            proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        5 => WorkProof::EarnOnlyCpu {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        // Work that commits to a reward address (`ComputeShare::reward`): tag 1's or tag 4's
        // fields, then the address.
        6 => {
            let work = WorkProof::CpuVm {
                nonce: take_u64(bytes, pos)?,
                digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        7 => {
            let work = WorkProof::RecursiveZkState {
                verified_tx_count: take_u32(bytes, pos)?,
                zk_nonce: take_u64(bytes, pos)?,
                state_root: Hash32::from_bytes(take32(bytes, pos)?),
                proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        _ => return None,
    };
    Some(ComputeShare {
        id,
        epoch,
        author,
        parents,
        work,
        verified_weight,
        signal_bits,
        reward,
    })
}

pub(super) fn encode_fast_tx(tx: &Transaction, out: &mut Vec<u8>) {
    let TransactionKind::FastTransfer {
        from,
        to_stealth,
        stealth_view_tag,
        amount,
        fee,
        nonce,
        commitment,
        innocence_nullifier,
    } = &tx.kind
    else {
        panic!("P2P FastTransfer codec expects FastTransfer variant");
    };
    out.extend_from_slice(tx.id.as_bytes());
    out.extend_from_slice(from.as_bytes());
    out.extend_from_slice(to_stealth.as_bytes());
    out.push(*stealth_view_tag);
    out.extend_from_slice(&amount.bits().to_le_bytes());
    out.extend_from_slice(&fee.bits().to_le_bytes());
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(commitment.as_bytes());
    match innocence_nullifier {
        Some(n) => {
            out.push(1);
            out.extend_from_slice(n.as_bytes());
        }
        None => out.push(0),
    }
    push_bytes(out, &tx.signature_bytes);
}

pub(super) fn decode_fast_tx(bytes: &[u8], pos: &mut usize) -> Option<Transaction> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let from = Address::from_bytes(take32(bytes, pos)?);
    let to_stealth = Address::from_bytes(take32(bytes, pos)?);
    let stealth_view_tag = *bytes.get(*pos)?;
    *pos += 1;
    let amount = Amount::from_bits(take_u64(bytes, pos)?);
    let fee = Amount::from_bits(take_u64(bytes, pos)?);
    let nonce = take_u64(bytes, pos)?;
    let commitment = Hash32::from_bytes(take32(bytes, pos)?);
    let has_null = *bytes.get(*pos)?;
    *pos += 1;
    let innocence_nullifier = if has_null == 1 {
        Some(Hash32::from_bytes(take32(bytes, pos)?))
    } else if has_null == 0 {
        None
    } else {
        return None;
    };
    let signature_bytes = take_bytes(bytes, pos)?;
    Some(Transaction {
        id,
        kind: TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        },
        signature_bytes,
    })
}

pub(super) fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

pub(super) fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let end = pos.checked_add(32)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    s.try_into().ok()
}

pub(super) fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

pub(super) fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

/// Largest contract record in a sync item (a compaction chunk of 16 pool notes is about
/// 28 KB; 1,024 pool roots are 32 KB).
pub const MAX_SYNC_CONTRACT_RECORD_BYTES: usize = 96 * 1024;

/// Largest contract RPC a peer gossips (a pool transaction plus its RPC framing).
pub const MAX_GOSSIPED_CONTRACT_RPC_BYTES: usize = crate::rpc::MAX_PQ_POOL_TX_BYTES + 1024;

pub(super) fn take_bytes(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = take_u32(bytes, pos)? as usize;
    let end = pos.checked_add(len)?;
    let s = bytes.get(*pos..end)?.to_vec();
    *pos = end;
    Some(s)
}

/// A stealth output's ML-KEM-768 ciphertext: exactly `STEALTH_KEM_CT_BYTES`.
pub(super) fn take_stealth_kem_ciphertext(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    take_bytes(bytes, pos).filter(|ct| ct.len() == STEALTH_KEM_CT_BYTES)
}
