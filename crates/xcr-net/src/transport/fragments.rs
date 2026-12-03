// SPDX-License-Identifier: Apache-2.0

//! Splitting a packet larger than one datagram into fragments and reassembling it, with per-peer bounds.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Largest UDP payload sent as a single datagram: fits the IPv6 minimum MTU (1,280 bytes) after
/// IP and UDP headers, and common VPN and tunnel overheads.
pub const MAX_DATAGRAM_BYTES: usize = 1_200;
/// Largest packet that may be sent at all (fragmented when above [`MAX_DATAGRAM_BYTES`]). Sized
/// for the largest finality commit: a quorum certificate of hybrid votes (about 51 KB) carrying
/// a k-of-n multisig spend (up to about 43 KB, `docs/QUANTUM_READINESS.md` item 10).
pub const MAX_FRAGMENTED_PACKET_BYTES: usize = 128 * 1024;

pub(crate) const FRAG_MAGIC: [u8; 4] = *b"XQF1";
pub(crate) const FRAG_HEADER_LEN: usize = 4 + 8 + 2 + 2; // magic + message id + index + count
pub(crate) const FRAG_CHUNK_BYTES: usize = MAX_DATAGRAM_BYTES - FRAG_HEADER_LEN;
pub(crate) const MAX_FRAGMENTS: usize = MAX_FRAGMENTED_PACKET_BYTES.div_ceil(FRAG_CHUNK_BYTES);

/// Incomplete reassemblies kept per sending address, and in segregated known-peer (`192`) vs
/// unknown-sender (`64`) pools so spoofed `XQF1` floods from random IPs can never evict an
/// established peer's in-flight hybrid transaction or STARK proof.
pub(crate) const MAX_PENDING_PER_PEER: usize = 8;
pub const MAX_KNOWN_PEER_REASSEMBLIES: usize = 192;
pub const MAX_UNKNOWN_PEER_REASSEMBLIES: usize = 64;
#[cfg(test)]
pub(crate) const MAX_PENDING_REASSEMBLIES: usize = MAX_UNKNOWN_PEER_REASSEMBLIES;
pub(crate) const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Splits an encoded packet into `XQF1` fragment datagrams (one datagram, unchanged, if it fits).
pub(crate) fn fragment_packet(message_id: u64, packet: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() > MAX_FRAGMENTED_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "packet of {} bytes exceeds the {MAX_FRAGMENTED_PACKET_BYTES}-byte transport limit",
                packet.len()
            ),
        ));
    }
    let count = packet.len().div_ceil(FRAG_CHUNK_BYTES) as u16;
    Ok(packet
        .chunks(FRAG_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
            d.extend_from_slice(&FRAG_MAGIC);
            d.extend_from_slice(&message_id.to_le_bytes());
            d.extend_from_slice(&(i as u16).to_le_bytes());
            d.extend_from_slice(&count.to_le_bytes());
            d.extend_from_slice(chunk);
            d
        })
        .collect())
}

/// Sends `packet` to `peer`, fragmenting it first if it exceeds [`MAX_DATAGRAM_BYTES`].
pub(crate) fn send_packet(
    socket: &UdpSocket,
    next_fragment_id: &mut u64,
    packet: &[u8],
    peer: SocketAddr,
) -> io::Result<()> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        socket.send_to(packet, peer)?;
        return Ok(());
    }
    let id = *next_fragment_id;
    *next_fragment_id = id.wrapping_add(1);
    for datagram in fragment_packet(id, packet)? {
        socket.send_to(&datagram, peer)?;
    }
    Ok(())
}

pub(crate) struct Reassembly {
    pub(super) parts: Vec<Option<Vec<u8>>>,
    pub(super) received: usize,
    pub(super) started: Instant,
}

/// Bounded two-pool reassembly of `XQF1` fragments keyed by `(sender, message id)`.
///
/// Known/established peers have a dedicated 192-slot pool isolated from the 64-slot unknown-sender
/// pool, preventing unauthenticated IP-spoofed fragment floods from starving active peers.
#[derive(Default)]
pub(crate) struct Reassembler {
    pub(super) known_pending: HashMap<(SocketAddr, u64), Reassembly>,
    pub(super) unknown_pending: HashMap<(SocketAddr, u64), Reassembly>,
}

impl Reassembler {
    /// Absorbs one fragment datagram; returns the whole packet once its last fragment arrives.
    /// Malformed, inconsistent, duplicate and over-limit fragments are ignored.
    pub(super) fn absorb(
        &mut self,
        src: SocketAddr,
        is_known_peer: bool,
        datagram: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        if datagram.len() <= FRAG_HEADER_LEN || datagram[0..4] != FRAG_MAGIC {
            return None;
        }
        let message_id = u64::from_le_bytes(datagram[4..12].try_into().ok()?);
        let index = u16::from_le_bytes(datagram[12..14].try_into().ok()?) as usize;
        let count = u16::from_le_bytes(datagram[14..16].try_into().ok()?) as usize;
        let chunk = &datagram[FRAG_HEADER_LEN..];
        let is_last = index + 1 == count;
        if !(2..=MAX_FRAGMENTS).contains(&count)
            || index >= count
            || chunk.len() > FRAG_CHUNK_BYTES
            || (!is_last && chunk.len() != FRAG_CHUNK_BYTES)
        {
            return None;
        }

        self.known_pending
            .retain(|_, r| now.saturating_duration_since(r.started) < REASSEMBLY_TIMEOUT);
        self.unknown_pending
            .retain(|_, r| now.saturating_duration_since(r.started) < REASSEMBLY_TIMEOUT);

        let key = (src, message_id);
        let use_known_pool = if self.known_pending.contains_key(&key) {
            true
        } else if self.unknown_pending.contains_key(&key) {
            false
        } else {
            is_known_peer
        };

        let (pool, pool_cap) = if use_known_pool {
            (&mut self.known_pending, MAX_KNOWN_PEER_REASSEMBLIES)
        } else {
            (&mut self.unknown_pending, MAX_UNKNOWN_PEER_REASSEMBLIES)
        };

        if !pool.contains_key(&key) {
            Self::make_room_in_pool(pool, src, pool_cap);
            pool.insert(
                key,
                Reassembly {
                    parts: vec![None; count],
                    received: 0,
                    started: now,
                },
            );
        }
        let entry = pool.get_mut(&key)?;
        if entry.parts.len() != count {
            return None;
        }
        if entry.parts[index].is_none() {
            entry.parts[index] = Some(chunk.to_vec());
            entry.received += 1;
        }
        if entry.received < count {
            return None;
        }
        let done = pool.remove(&key)?;
        let mut packet = Vec::with_capacity(count * FRAG_CHUNK_BYTES);
        for part in done.parts {
            packet.extend_from_slice(&part?);
        }
        Some(packet)
    }

    pub(super) fn make_room_in_pool(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        src: SocketAddr,
        pool_cap: usize,
    ) {
        let from_src = pool.keys().filter(|(a, _)| *a == src).count();
        let evict = if from_src >= MAX_PENDING_PER_PEER {
            Self::oldest_in_pool(pool, |(a, _)| *a == src)
        } else if pool.len() >= pool_cap {
            Self::oldest_in_pool(pool, |_| true)
        } else {
            None
        };
        if let Some(k) = evict {
            pool.remove(&k);
        }
    }

    pub(super) fn oldest_in_pool(
        pool: &HashMap<(SocketAddr, u64), Reassembly>,
        pick: impl Fn(&(SocketAddr, u64)) -> bool,
    ) -> Option<(SocketAddr, u64)> {
        pool.iter()
            .filter(|(k, _)| pick(k))
            .min_by_key(|(_, r)| r.started)
            .map(|(k, _)| *k)
    }

    #[cfg(test)]
    pub(super) fn pending_count(&self) -> usize {
        self.known_pending.len() + self.unknown_pending.len()
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.known_pending.clear();
        self.unknown_pending.clear();
    }
}
