// SPDX-License-Identifier: Apache-2.0

//! Real OS `std::net::UdpSocket` QUIC-style Multiplexed Datagram & Reliable Stream Transport.
//!
//! Provides two concurrent delivery modes over UDP without head-of-line blocking:
//! 1. **Unreliable 1-RTT Datagrams (`FLAG_DATAGRAM_1RTT`):** Zero-handshake-overhead quorum fanout
//!    for `FastPathRequest` and `FastPathVote` packets (~150-250 ms WAN target) on an independent
//!    1-RTT packet number space.
//! 2. **SACK-Tracked Reliable Frames (`FLAG_RELIABLE` + `FLAG_ACK_ONLY` + `FLAG_SACK`):** Dedicated
//!    monotonic reliable sequence numbers, contiguous cumulative ACK watermarks, 64-bit selective
//!    ACK (`SACK`) bitmasks, and connection-ID-authenticated ACKs so dropped reliable frames are
//!    never prematurely evicted by subsequent 1-RTT or out-of-order packets.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::{ChannelTag, WireFrame};

/// 4-byte transport header magic (`"XQ01"`).
pub const QUIC_UDP_MAGIC: [u8; 4] = *b"XQ01";

const FLAG_DATAGRAM_1RTT: u8 = 0x01;
const FLAG_RELIABLE: u8 = 0x02;
const FLAG_ACK_ONLY: u8 = 0x04;
const FLAG_SACK: u8 = 0x08;
const VALID_FLAGS_MASK: u8 = FLAG_DATAGRAM_1RTT | FLAG_RELIABLE | FLAG_ACK_ONLY | FLAG_SACK;

const HEADER_LEN: usize = 29; // 4 magic + 1 flags + 8 conn_id + 8 pkt_num + 8 ack_largest
const SACK_EXT_LEN: usize = 8; // optional 64-bit selective ACK bitmask when `FLAG_SACK` is set

/// Maximum peer sessions tracked concurrently by [`UdpQuicEndpoint`] before idle entries with no
/// unacknowledged reliable packets are evicted.
pub const MAX_TRACKED_PEERS: usize = 4_096;

/// Rotation window (`60s`) for [`StatelessCookieGuard`] return-routability secrets.
pub const COOKIE_ROTATION_WINDOW: Duration = Duration::from_secs(60);

/// Maximum unacknowledged outbound reliable frames buffered for any single peer.
pub const MAX_UNACKED_RELIABLE_PER_PEER: usize = 128;

/// Maximum retransmission attempts for an unacknowledged reliable frame before it is dropped.
pub const MAX_RELIABLE_RETRIES: usize = 10;

const MAX_OUT_OF_ORDER_RELIABLE_PER_PEER: usize = 256;

// ---------------------------------------------------------------------------------------------
// Stateless Return-Routability Cookie Guard
// ---------------------------------------------------------------------------------------------

struct CookieSecrets {
    current_secret: [u8; 32],
    previous_secret: [u8; 32],
    window_started: Instant,
}

/// Stateless HMAC/SHA-256 source-address cookie generator with automatic 60-second secret rotation.
///
/// Accepts cookies from both the active 60-second window and the immediately preceding 60-second
/// window so legitimate peers straddling a rotation boundary never fail return-routability checks.
pub struct StatelessCookieGuard {
    rotation_window: Duration,
    state: Mutex<CookieSecrets>,
}

impl Default for StatelessCookieGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl StatelessCookieGuard {
    pub fn new() -> Self {
        Self::with_rotation_window(COOKIE_ROTATION_WINDOW)
    }

    pub fn with_rotation_window(rotation_window: Duration) -> Self {
        let win = rotation_window.max(Duration::from_millis(1));
        Self {
            rotation_window: win,
            state: Mutex::new(CookieSecrets {
                current_secret: xcr_crypto::os_random_32(),
                previous_secret: xcr_crypto::os_random_32(),
                window_started: Instant::now(),
            }),
        }
    }

    /// Computes the current 8-byte return-routability cookie for `src`.
    pub fn cookie_for(&self, src: SocketAddr) -> [u8; 8] {
        self.cookie_for_at(src, Instant::now())
    }

    /// Verifies `cookie` against `src` across the current and previous rotation windows.
    pub fn verify_cookie(&self, src: SocketAddr, cookie: &[u8; 8]) -> bool {
        self.verify_cookie_at(src, cookie, Instant::now())
    }

    fn cookie_for_at(&self, src: SocketAddr, now: Instant) -> [u8; 8] {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        compute_addr_cookie(&guard.current_secret, src)
    }

    fn verify_cookie_at(&self, src: SocketAddr, cookie: &[u8; 8], now: Instant) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::maybe_rotate(&mut guard, self.rotation_window, now);
        let cur = compute_addr_cookie(&guard.current_secret, src);
        let prev = compute_addr_cookie(&guard.previous_secret, src);
        xcr_crypto::ct_eq_slice(&cur, cookie) || xcr_crypto::ct_eq_slice(&prev, cookie)
    }

    fn maybe_rotate(state: &mut CookieSecrets, rotation_window: Duration, now: Instant) {
        let elapsed = now.saturating_duration_since(state.window_started);
        if elapsed < rotation_window {
            return;
        }
        if elapsed >= rotation_window.saturating_mul(2) {
            state.previous_secret = xcr_crypto::os_random_32();
            state.current_secret = xcr_crypto::os_random_32();
            state.window_started = now;
        } else {
            state.previous_secret = state.current_secret;
            state.current_secret = xcr_crypto::os_random_32();
            state.window_started += rotation_window;
        }
    }
}

fn compute_addr_cookie(secret: &[u8; 32], src: SocketAddr) -> [u8; 8] {
    let mut addr_buf = [0u8; 19];
    let addr_len = match src {
        SocketAddr::V4(v4) => {
            addr_buf[0] = 4;
            addr_buf[1..5].copy_from_slice(&v4.ip().octets());
            addr_buf[5..7].copy_from_slice(&v4.port().to_le_bytes());
            7
        }
        SocketAddr::V6(v6) => {
            addr_buf[0] = 6;
            addr_buf[1..17].copy_from_slice(&v6.ip().octets());
            addr_buf[17..19].copy_from_slice(&v6.port().to_le_bytes());
            19
        }
    };
    let digest = xcr_crypto::domain_hash(
        "XCR.NET.STATELESS_COOKIE.V1",
        &[secret, &addr_buf[..addr_len]],
    );
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.0[..8]);
    out
}

// ---------------------------------------------------------------------------------------------
// Application-level fragmentation (`XQF1`)
//
// Hybrid Schnorr + ML-DSA-65 transactions are 3.4-5.4 KB (`docs/QUANTUM_READINESS.md` item 6), above a
// single safe UDP datagram. Rather than rely on IP fragmentation, which many networks drop, any
// encoded packet larger than `MAX_DATAGRAM_BYTES` is split into `XQF1` fragment datagrams and
// reassembled before normal decoding. Small packets are sent exactly as before. Retransmission
// and ACKs still work on whole packets. Fragments carry no authentication of their own: the
// reassembled packet must still pass the `WireFrame` tag, and P2P payloads their AEAD.
// ---------------------------------------------------------------------------------------------

/// Largest UDP payload sent as a single datagram: fits the IPv6 minimum MTU (1,280 bytes) after
/// IP and UDP headers, and common VPN and tunnel overheads.
pub const MAX_DATAGRAM_BYTES: usize = 1_200;
/// Largest packet that may be sent at all (fragmented when above [`MAX_DATAGRAM_BYTES`]). Sized
/// for the largest finality commit: a quorum certificate of hybrid votes (about 51 KB) carrying
/// a k-of-n multisig spend (up to about 43 KB, `docs/QUANTUM_READINESS.md` item 10).
pub const MAX_FRAGMENTED_PACKET_BYTES: usize = 128 * 1024;

const FRAG_MAGIC: [u8; 4] = *b"XQF1";
const FRAG_HEADER_LEN: usize = 4 + 8 + 2 + 2; // magic + message id + index + count
const FRAG_CHUNK_BYTES: usize = MAX_DATAGRAM_BYTES - FRAG_HEADER_LEN;
const MAX_FRAGMENTS: usize = MAX_FRAGMENTED_PACKET_BYTES.div_ceil(FRAG_CHUNK_BYTES);

/// Incomplete reassemblies kept per sending address, and in segregated known-peer (`192`) vs
/// unknown-sender (`64`) pools so spoofed `XQF1` floods from random IPs can never evict an
/// established peer's in-flight hybrid transaction or STARK proof.
const MAX_PENDING_PER_PEER: usize = 8;
pub const MAX_KNOWN_PEER_REASSEMBLIES: usize = 192;
pub const MAX_UNKNOWN_PEER_REASSEMBLIES: usize = 64;
#[cfg(test)]
const MAX_PENDING_REASSEMBLIES: usize = MAX_UNKNOWN_PEER_REASSEMBLIES;
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Splits an encoded packet into `XQF1` fragment datagrams (one datagram, unchanged, if it fits).
fn fragment_packet(message_id: u64, packet: &[u8]) -> io::Result<Vec<Vec<u8>>> {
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
fn send_packet(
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

struct Reassembly {
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    started: Instant,
}

/// Bounded two-pool reassembly of `XQF1` fragments keyed by `(sender, message id)`.
///
/// Known/established peers have a dedicated 192-slot pool isolated from the 64-slot unknown-sender
/// pool, preventing unauthenticated IP-spoofed fragment floods from starving active peers.
#[derive(Default)]
struct Reassembler {
    known_pending: HashMap<(SocketAddr, u64), Reassembly>,
    unknown_pending: HashMap<(SocketAddr, u64), Reassembly>,
}

impl Reassembler {
    /// Absorbs one fragment datagram; returns the whole packet once its last fragment arrives.
    /// Malformed, inconsistent, duplicate and over-limit fragments are ignored.
    fn absorb(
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

    fn make_room_in_pool(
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

    fn oldest_in_pool(
        pool: &HashMap<(SocketAddr, u64), Reassembly>,
        pick: impl Fn(&(SocketAddr, u64)) -> bool,
    ) -> Option<(SocketAddr, u64)> {
        pool.iter()
            .filter(|(k, _)| pick(k))
            .min_by_key(|(_, r)| r.started)
            .map(|(k, _)| *k)
    }

    #[cfg(test)]
    fn pending_count(&self) -> usize {
        self.known_pending.len() + self.unknown_pending.len()
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.known_pending.clear();
        self.unknown_pending.clear();
    }
}

#[inline]
fn write_quic_header(
    out: &mut Vec<u8>,
    mut flags: u8,
    connection_id: u64,
    packet_number: u64,
    ack_largest: u64,
    sack_bitmask: u64,
) {
    if sack_bitmask != 0 {
        flags |= FLAG_SACK;
    }
    out.extend_from_slice(&QUIC_UDP_MAGIC);
    out.push(flags);
    out.extend_from_slice(&connection_id.to_le_bytes());
    out.extend_from_slice(&packet_number.to_le_bytes());
    out.extend_from_slice(&ack_largest.to_le_bytes());
    if (flags & FLAG_SACK) != 0 {
        out.extend_from_slice(&sack_bitmask.to_le_bytes());
    }
}

/// Decoded QUIC-style UDP transport packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPacket {
    pub connection_id: u64,
    pub packet_number: u64,
    /// Highest contiguous reliable packet sequence number received from the peer (`1..=ack_largest`).
    pub ack_largest: u64,
    /// Selective ACK bitmask where bit `k` (`0..64`) acknowledges out-of-order reliable packet
    /// `ack_largest + 2 + k`.
    pub sack_bitmask: u64,
    pub reliable: bool,
    pub frame: Option<WireFrame>, // `None` for pure standalone ACK packets
}

impl QuicPacket {
    pub fn encode(&self, flags: u8) -> Vec<u8> {
        let frame_cap = self.frame.as_ref().map_or(0, |f| 18 + f.payload.len());
        let mut out = Vec::with_capacity(HEADER_LEN + SACK_EXT_LEN + frame_cap);
        write_quic_header(
            &mut out,
            flags,
            self.connection_id,
            self.packet_number,
            self.ack_largest,
            self.sack_bitmask,
        );
        if let Some(f) = &self.frame {
            WireFrame::encode_raw_into(f.channel, &f.payload, &mut out);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<(u8, Self)> {
        if raw.len() < HEADER_LEN || raw[0..4] != QUIC_UDP_MAGIC {
            return None;
        }
        let flags = raw[4];
        if (flags & !VALID_FLAGS_MASK) != 0 {
            return None;
        }
        let mode_bits = flags & (FLAG_DATAGRAM_1RTT | FLAG_RELIABLE | FLAG_ACK_ONLY);
        if mode_bits.count_ones() != 1 {
            return None;
        }

        let connection_id = u64::from_le_bytes(raw[5..13].try_into().ok()?);
        let packet_number = u64::from_le_bytes(raw[13..21].try_into().ok()?);
        let ack_largest = u64::from_le_bytes(raw[21..29].try_into().ok()?);
        if (flags & FLAG_RELIABLE) != 0 && packet_number == 0 {
            return None;
        }

        let (hdr_end, sack_bitmask) = if (flags & FLAG_SACK) != 0 {
            if raw.len() < HEADER_LEN + SACK_EXT_LEN {
                return None;
            }
            let mask =
                u64::from_le_bytes(raw[HEADER_LEN..HEADER_LEN + SACK_EXT_LEN].try_into().ok()?);
            (HEADER_LEN + SACK_EXT_LEN, mask)
        } else {
            (HEADER_LEN, 0u64)
        };

        let frame = if (flags & FLAG_ACK_ONLY) != 0 {
            if raw.len() != hdr_end {
                return None;
            }
            None
        } else {
            Some(WireFrame::decode(&raw[hdr_end..])?)
        };

        Some((
            flags,
            Self {
                connection_id,
                packet_number,
                ack_largest,
                sack_bitmask,
                reliable: (flags & FLAG_RELIABLE) != 0,
                frame,
            },
        ))
    }
}

struct UnackedReliableFrame {
    encoded_frame: Vec<u8>,
    retries: usize,
}

struct PeerSession {
    next_1rtt_seq: u64,
    next_reliable_seq: u64,
    contiguous_reliable_received: u64,
    out_of_order_reliable: BTreeSet<u64>,
    /// Unacknowledged outbound reliable `WireFrame` payloads keyed by `reliable_seq`.
    unacked_reliable: BTreeMap<u64, UnackedReliableFrame>,
    remote_connection_id: Option<u64>,
    established: bool,
    last_active: Instant,
}

impl PeerSession {
    fn new(now: Instant) -> Self {
        Self {
            next_1rtt_seq: 0,
            next_reliable_seq: 0,
            contiguous_reliable_received: 0,
            out_of_order_reliable: BTreeSet::new(),
            unacked_reliable: BTreeMap::new(),
            remote_connection_id: None,
            established: false,
            last_active: now,
        }
    }

    #[inline]
    fn sack_state(&self) -> (u64, u64) {
        let base = self.contiguous_reliable_received;
        let mut mask = 0u64;
        if !self.out_of_order_reliable.is_empty() {
            let lo = base.saturating_add(2);
            let hi = base.saturating_add(65);
            for &seq in self.out_of_order_reliable.range(lo..=hi) {
                mask |= 1u64 << (seq - lo);
            }
        }
        (base, mask)
    }

    /// Applies a peer's cumulative `ack_largest` watermark and 64-bit `sack_bitmask`.
    /// Rejects ghost ACKs claiming sequence numbers beyond `self.next_reliable_seq`.
    fn apply_peer_ack(&mut self, ack_largest: u64, sack_bitmask: u64) -> bool {
        if ack_largest > self.next_reliable_seq {
            return false;
        }
        if sack_bitmask != 0 {
            let max_bit = 63 - sack_bitmask.leading_zeros() as u64;
            let Some(highest_sacked) = ack_largest.checked_add(2 + max_bit) else {
                return false;
            };
            if highest_sacked > self.next_reliable_seq {
                return false;
            }
        }

        if let Some((&first_num, _)) = self.unacked_reliable.first_key_value()
            && first_num <= ack_largest
        {
            if self
                .unacked_reliable
                .last_key_value()
                .is_some_and(|(&last_num, _)| last_num <= ack_largest)
            {
                self.unacked_reliable.clear();
            } else {
                self.unacked_reliable = self.unacked_reliable.split_off(&(ack_largest + 1));
            }
        }

        if sack_bitmask != 0 && !self.unacked_reliable.is_empty() {
            let mut rem = sack_bitmask;
            while rem != 0 {
                let bit = rem.trailing_zeros() as u64;
                rem &= rem - 1;
                let sacked_seq = ack_largest + 2 + bit;
                self.unacked_reliable.remove(&sacked_seq);
            }
        }
        true
    }
}

/// Multiplexed UDP endpoint supporting 1-RTT quorum datagrams and SACK-tracked reliable frames.
pub struct UdpQuicEndpoint {
    socket: UdpSocket,
    local_addr: SocketAddr,
    connection_id: u64,
    peers: HashMap<SocketAddr, PeerSession>,
    tx_buf: Vec<u8>,
    rx_buf: Box<[u8; 65_535]>,
    next_fragment_id: u64,
    reassembler: Reassembler,
    cookie_guard: StatelessCookieGuard,
    receiver: Option<ReceiveThread>,
}

/// Datagrams the most a receive thread queues before it drops new ones (about 20 MB of
/// full-size datagrams, far more than an operating-system socket buffer holds).
const RECEIVE_QUEUE_DATAGRAMS: usize = 16_384;

/// A thread that drains the socket into a queue as fast as datagrams arrive, so bursts
/// aren't lost in the operating system's small socket buffer (64 KB by default on Windows)
/// while the caller is busy. See [`UdpQuicEndpoint::spawn_receive_thread`].
struct ReceiveThread {
    rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    queued: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    read_timeout: Duration,
}

impl Drop for ReceiveThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl UdpQuicEndpoint {
    /// Starts a thread that reads every datagram from the socket into a queue, which
    /// [`Self::recv_packet`] then reads from. Without it, a burst that arrives while the caller
    /// is busy overflows the operating system's socket buffer, and the lost packets cost a
    /// retransmission timeout each (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.1). The thread
    /// stops when the endpoint is dropped.
    pub fn spawn_receive_thread(&mut self) -> io::Result<()> {
        if self.receiver.is_some() {
            return Ok(());
        }
        let read_timeout = self
            .socket
            .read_timeout()?
            .unwrap_or(Duration::from_millis(4));
        let socket = self.socket.try_clone()?;
        // The clone shares the socket: its timeout only bounds how long the thread takes to
        // notice that it should stop.
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        let (tx, rx) = mpsc::sync_channel::<(Vec<u8>, SocketAddr)>(RECEIVE_QUEUE_DATAGRAMS);
        let queued = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (thread_queued, thread_stop) = (Arc::clone(&queued), Arc::clone(&stop));
        thread::Builder::new()
            .name("xcr-udp-recv".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65_535];
                while !thread_stop.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            thread_queued.fetch_add(1, Ordering::Relaxed);
                            match tx.try_send((buf[..len].to_vec(), src)) {
                                Ok(()) => {}
                                // Queue full: drop it, as a full socket buffer would.
                                Err(mpsc::TrySendError::Full(_)) => {
                                    thread_queued.fetch_sub(1, Ordering::Relaxed);
                                }
                                Err(mpsc::TrySendError::Disconnected(_)) => break,
                            }
                        }
                        // Timeouts, and Windows reporting ICMP "port unreachable" as a reset.
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::ConnectionReset
                            ) => {}
                        Err(_) => thread::sleep(Duration::from_millis(1)),
                    }
                }
            })?;
        self.receiver = Some(ReceiveThread {
            rx,
            queued,
            stop,
            read_timeout,
        });
        Ok(())
    }

    /// Binds to `bind_addr` (e.g. `127.0.0.1:9400` or `0.0.0.0:9400`) with `read_timeout`.
    pub fn bind(
        bind_addr: SocketAddr,
        connection_id: u64,
        read_timeout: Duration,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_read_timeout(Some(read_timeout))?;
        let local_addr = socket.local_addr()?;
        let rx_buf: Box<[u8; 65_535]> = vec![0u8; 65_535]
            .into_boxed_slice()
            .try_into()
            .expect("exact 65_535-byte UDP receive buffer");
        Ok(Self {
            socket,
            local_addr,
            connection_id,
            peers: HashMap::new(),
            tx_buf: Vec::with_capacity(1_500),
            rx_buf,
            // Random start so fragments from before a restart can't be mistaken for new ones.
            next_fragment_id: {
                let mut b = [0u8; 8];
                xcr_crypto::os_random_fill(&mut b);
                u64::from_le_bytes(b)
            },
            reassembler: Reassembler::default(),
            cookie_guard: StatelessCookieGuard::new(),
            receiver: None,
        })
    }

    /// Binds an ephemeral local UDP port (`127.0.0.1:0`) with `read_timeout`.
    pub fn bind_loopback(connection_id: u64, read_timeout: Duration) -> io::Result<Self> {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        Self::bind(addr, connection_id, read_timeout)
    }

    #[inline]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[inline]
    pub const fn cookie_guard(&self) -> &StatelessCookieGuard {
        &self.cookie_guard
    }

    /// Computes a stateless 8-byte return-routability cookie for `src`.
    #[inline]
    pub fn cookie_for(&self, src: SocketAddr) -> [u8; 8] {
        self.cookie_guard.cookie_for(src)
    }

    /// Verifies a stateless 8-byte return-routability cookie for `src` across current + previous 60s windows.
    #[inline]
    pub fn verify_cookie(&self, src: SocketAddr, cookie: &[u8; 8]) -> bool {
        self.cookie_guard.verify_cookie(src, cookie)
    }

    /// Lets this endpoint send to a broadcast address, for finding nodes on the local network.
    pub fn set_broadcast(&self, on: bool) -> io::Result<()> {
        self.socket.set_broadcast(on)
    }

    /// Marks `peer` as cryptographically authenticated once a Noise P2P handshake completes,
    /// protecting its session and fragment reassembly pool from unauthenticated peer eviction.
    pub fn mark_peer_authenticated(&mut self, peer: SocketAddr) {
        let now = Instant::now();
        if Self::is_unicast_peer(&peer) && self.ensure_peer_capacity(peer) {
            let session = self
                .peers
                .entry(peer)
                .or_insert_with(|| PeerSession::new(now));
            session.established = true;
            session.last_active = now;
        } else if let Some(session) = self.peers.get_mut(&peer) {
            session.established = true;
            session.last_active = now;
        }
    }

    fn is_known_peer(&self, src: &SocketAddr) -> bool {
        self.peers.get(src).is_some_and(|s| s.established)
    }

    /// Ensures `peer` can be inserted into `self.peers` without exceeding [`MAX_TRACKED_PEERS`],
    /// evicting the oldest idle session whose `unacked_reliable` queue is empty.
    fn ensure_peer_capacity(&mut self, peer: SocketAddr) -> bool {
        if self.peers.contains_key(&peer) || self.peers.len() < MAX_TRACKED_PEERS {
            return true;
        }
        let candidate = self
            .peers
            .iter()
            .filter(|(_, s)| s.unacked_reliable.is_empty() && !s.established)
            .min_by_key(|(_, s)| s.last_active)
            .map(|(addr, _)| *addr)
            .or_else(|| {
                self.peers
                    .iter()
                    .filter(|(_, s)| s.unacked_reliable.is_empty())
                    .min_by_key(|(_, s)| s.last_active)
                    .map(|(addr, _)| *addr)
            });
        if let Some(evict_addr) = candidate {
            self.peers.remove(&evict_addr);
            true
        } else {
            false
        }
    }

    fn is_unicast_peer(peer: &SocketAddr) -> bool {
        match peer.ip() {
            std::net::IpAddr::V4(v4) => {
                !v4.is_broadcast() && !v4.is_multicast() && !v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => !v6.is_multicast() && !v6.is_unspecified(),
        }
    }

    /// Encodes and sends a 1-RTT UDP datagram directly into the endpoint's reusable `tx_buf`
    /// without allocating a `WireFrame` or cloning `payload`.
    pub fn send_1rtt_raw(
        &mut self,
        peer: SocketAddr,
        channel: ChannelTag,
        payload: &[u8],
    ) -> io::Result<u64> {
        let now = Instant::now();
        let (pkt_num, ack_largest, sack_bitmask) =
            if Self::is_unicast_peer(&peer) && self.ensure_peer_capacity(peer) {
                let session = self
                    .peers
                    .entry(peer)
                    .or_insert_with(|| PeerSession::new(now));
                session.last_active = now;
                session.next_1rtt_seq = session.next_1rtt_seq.wrapping_add(1);
                let (ack_l, mask) = session.sack_state();
                (session.next_1rtt_seq, ack_l, mask)
            } else {
                (1, 0, 0)
            };

        self.tx_buf.clear();
        self.tx_buf
            .reserve(HEADER_LEN + SACK_EXT_LEN + 18 + payload.len());
        write_quic_header(
            &mut self.tx_buf,
            FLAG_DATAGRAM_1RTT,
            self.connection_id,
            pkt_num,
            ack_largest,
            sack_bitmask,
        );
        WireFrame::encode_raw_into(channel, payload, &mut self.tx_buf);
        send_packet(&self.socket, &mut self.next_fragment_id, &self.tx_buf, peer)?;
        Ok(pkt_num)
    }

    /// Sends a zero-head-of-line-blocking 1-RTT UDP datagram (`FastPathRequest` / `FastPathVote`).
    pub fn send_1rtt_datagram(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        self.send_1rtt_raw(peer, frame.channel, &frame.payload)
    }

    /// Sends a reliable frame on its dedicated reliable sequence space and retains it in
    /// `unacked_reliable` until acknowledged (cumulatively or via SACK) by `peer`.
    pub fn send_reliable(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        if self
            .peers
            .get(&peer)
            .is_some_and(|s| s.unacked_reliable.len() >= MAX_UNACKED_RELIABLE_PER_PEER)
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "per-peer unacknowledged reliable queue full",
            ));
        }
        if !self.ensure_peer_capacity(peer) {
            return Err(io::Error::other(
                "peer table saturated with unacknowledged reliable flows",
            ));
        }
        let now = Instant::now();
        let session = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerSession::new(now));
        session.last_active = now;
        session.next_reliable_seq += 1;
        let reliable_seq = session.next_reliable_seq;
        let (ack_largest, sack_bitmask) = session.sack_state();

        let encoded_frame = frame.encode();
        self.tx_buf.clear();
        self.tx_buf
            .reserve(HEADER_LEN + SACK_EXT_LEN + encoded_frame.len());
        write_quic_header(
            &mut self.tx_buf,
            FLAG_RELIABLE,
            self.connection_id,
            reliable_seq,
            ack_largest,
            sack_bitmask,
        );
        self.tx_buf.extend_from_slice(&encoded_frame);
        send_packet(&self.socket, &mut self.next_fragment_id, &self.tx_buf, peer)?;
        session.unacked_reliable.insert(
            reliable_seq,
            UnackedReliableFrame {
                encoded_frame,
                retries: 0,
            },
        );
        Ok(reliable_seq)
    }

    /// Retransmits all currently unacknowledged reliable packets across peers with up-to-date
    /// cumulative ACK + SACK headers, dropping frames after [`MAX_RELIABLE_RETRIES`] attempts.
    pub fn retransmit_unacked(&mut self) -> io::Result<usize> {
        let mut resent = 0usize;
        for (&peer, session) in &mut self.peers {
            session
                .unacked_reliable
                .retain(|_, frame| frame.retries < MAX_RELIABLE_RETRIES);
            if session.unacked_reliable.is_empty() {
                continue;
            }
            let (ack_largest, sack_bitmask) = session.sack_state();
            for (&reliable_seq, frame) in &mut session.unacked_reliable {
                frame.retries += 1;
                self.tx_buf.clear();
                self.tx_buf
                    .reserve(HEADER_LEN + SACK_EXT_LEN + frame.encoded_frame.len());
                write_quic_header(
                    &mut self.tx_buf,
                    FLAG_RELIABLE,
                    self.connection_id,
                    reliable_seq,
                    ack_largest,
                    sack_bitmask,
                );
                self.tx_buf.extend_from_slice(&frame.encoded_frame);
                send_packet(&self.socket, &mut self.next_fragment_id, &self.tx_buf, peer)?;
                resent += 1;
            }
            session
                .unacked_reliable
                .retain(|_, frame| frame.retries < MAX_RELIABLE_RETRIES);
        }
        Ok(resent)
    }

    /// `true` if a datagram is already waiting to be read. Never blocks: used to decide whether
    /// the node is idle (sign a vote now) or busy (let more votes join the batch).
    pub fn has_pending_datagram(&self) -> bool {
        if let Some(r) = &self.receiver {
            return r.queued.load(Ordering::Relaxed) > 0;
        }
        if self.socket.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0u8; 1];
        let pending = match self.socket.peek_from(&mut probe) {
            Ok(_) => true,
            // Nothing queued, or a stale ICMP "port unreachable" (Windows) rather than data.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionReset
                ) =>
            {
                false
            }
            // Windows reports a datagram larger than the 1-byte probe as an error: still data.
            Err(_) => true,
        };
        let _ = self.socket.set_nonblocking(false);
        pending
    }

    /// Returns the number of reliable packets still awaiting peer acknowledgment.
    pub fn pending_reliable_count(&self, peer: &SocketAddr) -> usize {
        self.peers
            .get(peer)
            .map(|s| s.unacked_reliable.len())
            .unwrap_or(0)
    }

    fn send_standalone_ack(
        socket: &UdpSocket,
        connection_id: u64,
        session: &mut PeerSession,
        peer: SocketAddr,
    ) {
        session.next_1rtt_seq = session.next_1rtt_seq.wrapping_add(1);
        let (ack_largest, sack_bitmask) = session.sack_state();
        let mut ack_buf = Vec::with_capacity(HEADER_LEN + SACK_EXT_LEN);
        write_quic_header(
            &mut ack_buf,
            FLAG_ACK_ONLY,
            connection_id,
            session.next_1rtt_seq,
            ack_largest,
            sack_bitmask,
        );
        let _ = socket.send_to(&ack_buf, peer);
    }

    /// Receives and authenticates the next UDP packet, retiring cumulatively or selectively ACKed
    /// reliable packets and replying with a standalone ACK (+ SACK bitmask on gaps) when a reliable
    /// frame arrives.
    pub fn recv_packet(&mut self) -> io::Result<(SocketAddr, QuicPacket)> {
        loop {
            let (len, src) = if let Some(r) = &self.receiver {
                match r.rx.recv_timeout(r.read_timeout) {
                    Ok((datagram, src)) => {
                        r.queued.fetch_sub(1, Ordering::Relaxed);
                        let len = datagram.len().min(self.rx_buf.len());
                        self.rx_buf[..len].copy_from_slice(&datagram[..len]);
                        (len, src)
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(io::Error::other("UDP receive thread stopped"));
                    }
                }
            } else {
                match self.socket.recv_from(&mut *self.rx_buf) {
                    Ok(pair) => pair,
                    // On Windows, Winsock surfaces ICMP Port Unreachable from a closed remote UDP
                    // peer as `ConnectionReset` (WSAECONNRESET / 10054) on `recv_from`; ignore it.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e),
                }
            };

            let now = Instant::now();
            let decoded = if self.rx_buf[..len].starts_with(&FRAG_MAGIC) {
                let known = self.is_known_peer(&src);
                let fragment = self.rx_buf[..len].to_vec();
                match self.reassembler.absorb(src, known, &fragment, now) {
                    Some(packet) => QuicPacket::decode(&packet),
                    None => continue, // more fragments to come, or a fragment we ignore
                }
            } else {
                QuicPacket::decode(&self.rx_buf[..len])
            };
            let Some((flags, pkt)) = decoded else {
                continue; // Drop malformed or unauthenticated datagrams silently
            };

            if (flags & FLAG_ACK_ONLY) != 0 {
                // Standalone ACKs from unknown IPs or with mismatched `connection_id` are dropped!
                let Some(session) = self.peers.get_mut(&src) else {
                    continue;
                };
                match session.remote_connection_id {
                    Some(expected_cid) if pkt.connection_id != expected_cid => continue,
                    Some(_) => {
                        if !session.apply_peer_ack(pkt.ack_largest, pkt.sack_bitmask) {
                            continue;
                        }
                    }
                    None => {
                        if session.unacked_reliable.is_empty()
                            || (pkt.ack_largest == 0 && pkt.sack_bitmask == 0)
                            || !session.apply_peer_ack(pkt.ack_largest, pkt.sack_bitmask)
                        {
                            continue;
                        }
                        session.remote_connection_id = Some(pkt.connection_id);
                    }
                }
                session.last_active = now;
                return Ok((src, pkt));
            }

            if !self.ensure_peer_capacity(src) {
                continue;
            }
            let session = self
                .peers
                .entry(src)
                .or_insert_with(|| PeerSession::new(now));
            session.last_active = now;
            if session.remote_connection_id.is_none() {
                session.remote_connection_id = Some(pkt.connection_id);
            }
            if session.remote_connection_id == Some(pkt.connection_id) {
                let _ = session.apply_peer_ack(pkt.ack_largest, pkt.sack_bitmask);
            }

            if (flags & FLAG_RELIABLE) != 0 {
                let seq = pkt.packet_number;
                if seq <= session.contiguous_reliable_received
                    || session.out_of_order_reliable.contains(&seq)
                {
                    // Duplicate retransmission of an already-received reliable frame: re-ACK and deduplicate.
                    Self::send_standalone_ack(&self.socket, self.connection_id, session, src);
                    continue;
                }
                if seq == session.contiguous_reliable_received + 1 {
                    session.contiguous_reliable_received = seq;
                    while session
                        .out_of_order_reliable
                        .remove(&(session.contiguous_reliable_received + 1))
                    {
                        session.contiguous_reliable_received += 1;
                    }
                } else if session.out_of_order_reliable.len() < MAX_OUT_OF_ORDER_RELIABLE_PER_PEER {
                    session.out_of_order_reliable.insert(seq);
                }
                Self::send_standalone_ack(&self.socket, self.connection_id, session, src);
            }

            let _ = ChannelTag::ShareDagGossip;
            return Ok((src, pkt));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn hybrid_sized_frames_cross_real_udp_as_fragments_and_ack_once() {
        let timeout = Duration::from_millis(500);
        let mut a = UdpQuicEndpoint::bind_loopback(0x1001, timeout).unwrap();
        let mut b = UdpQuicEndpoint::bind_loopback(0x2002, timeout).unwrap();
        let (addr_a, addr_b) = (a.local_addr(), b.local_addr());

        // A first hybrid spend (~5.4 KB signature) and a 40 KB reliable frame.
        for (reliable, size) in [(false, 5_600usize), (true, 40_000)] {
            let frame = WireFrame {
                channel: ChannelTag::ShareDagGossip,
                payload: (0..size).map(|i| (i % 251) as u8).collect(),
            };
            if reliable {
                a.send_reliable(addr_b, &frame).unwrap();
            } else {
                a.send_1rtt_datagram(addr_b, &frame).unwrap();
            }
            let (from, pkt) = b.recv_packet().unwrap();
            assert_eq!(from, addr_a);
            assert_eq!(pkt.reliable, reliable);
            assert_eq!(pkt.frame.unwrap(), frame);
        }
        // The reliable frame is acknowledged as one packet.
        assert_eq!(a.pending_reliable_count(&addr_b), 1);
        let (_, ack) = a.recv_packet().unwrap();
        assert!(ack.frame.is_none());
        assert_eq!(a.pending_reliable_count(&addr_b), 0);
        assert_eq!(b.reassembler.pending_count(), 0);
    }

    #[test]
    fn fragments_reassemble_out_of_order_with_duplicates() {
        let packet: Vec<u8> = (0..9_000u32).map(|i| (i * 7) as u8).collect();
        let frags = fragment_packet(42, &packet).unwrap();
        assert_eq!(frags.len(), packet.len().div_ceil(FRAG_CHUNK_BYTES));
        assert!(frags.iter().all(|f| f.len() <= MAX_DATAGRAM_BYTES));

        let mut r = Reassembler::default();
        let now = Instant::now();
        let mut order: Vec<usize> = (0..frags.len()).rev().collect();
        order.insert(2, 0); // a duplicate of the final-to-arrive fragment
        let mut out = None;
        for &i in &order {
            out = r.absorb(addr(1), false, &frags[i], now).or(out);
        }
        assert_eq!(out.as_deref(), Some(&packet[..]));
        // The duplicate that arrived after completion opens a stale entry, which simply expires.
        assert_eq!(r.pending_count(), 1);
        r.clear();

        // The same message id from another sender is kept apart.
        let other = fragment_packet(42, &[9u8; 3_000]).unwrap();
        assert!(r.absorb(addr(2), false, &other[0], now).is_none());
        assert!(r.absorb(addr(1), false, &frags[0], now).is_none());
        assert_eq!(r.pending_count(), 2);
    }

    #[test]
    fn small_packets_are_not_fragmented_and_oversized_ones_are_refused() {
        let small = vec![1u8; MAX_DATAGRAM_BYTES];
        assert_eq!(fragment_packet(1, &small).unwrap(), vec![small]);
        assert!(fragment_packet(1, &vec![0u8; MAX_FRAGMENTED_PACKET_BYTES + 1]).is_err());
        assert!(fragment_packet(1, &vec![0u8; MAX_FRAGMENTED_PACKET_BYTES]).is_ok());
    }

    #[test]
    fn malformed_fragments_are_ignored() {
        let frags = fragment_packet(7, &[5u8; 4_000]).unwrap();
        let now = Instant::now();
        let mut r = Reassembler::default();
        let mut bad_count = frags[0].clone();
        bad_count[14..16].copy_from_slice(&(MAX_FRAGMENTS as u16 + 1).to_le_bytes());
        let mut bad_index = frags[0].clone();
        bad_index[12..14].copy_from_slice(&9u16.to_le_bytes());
        let mut short_middle = frags[1].clone();
        short_middle.truncate(FRAG_HEADER_LEN + 10);
        for f in [
            &bad_count,
            &bad_index,
            &short_middle,
            &frags[0][..FRAG_HEADER_LEN].to_vec(),
        ] {
            assert!(r.absorb(addr(1), false, f, now).is_none());
        }
        assert_eq!(r.pending_count(), 0);

        // A fragment claiming a different count than its message's first fragment is dropped.
        assert!(r.absorb(addr(1), false, &frags[0], now).is_none());
        let mut wrong_count = frags[1].clone();
        wrong_count[14..16].copy_from_slice(&9u16.to_le_bytes());
        assert!(r.absorb(addr(1), false, &wrong_count, now).is_none());
        assert!(r.absorb(addr(1), false, &frags[1], now).is_none());
        let (last, middle) = frags[2..].split_last().unwrap();
        for f in middle {
            assert!(r.absorb(addr(1), false, f, now).is_none());
        }
        assert_eq!(
            r.absorb(addr(1), false, last, now).as_deref(),
            Some(&[5u8; 4_000][..])
        );
    }

    #[test]
    fn incomplete_reassemblies_are_bounded_and_expire() {
        let now = Instant::now();
        let mut r = Reassembler::default();
        // One flooding sender can hold at most MAX_PENDING_PER_PEER messages.
        for id in 0..100u64 {
            let f = fragment_packet(id, &[0u8; 3_000]).unwrap();
            r.absorb(addr(1), false, &f[0], now);
        }
        assert_eq!(r.pending_count(), MAX_PENDING_PER_PEER);
        // Many senders together are capped at MAX_PENDING_REASSEMBLIES.
        for port in 2..200u16 {
            let f = fragment_packet(1, &[0u8; 3_000]).unwrap();
            r.absorb(addr(port), false, &f[0], now);
        }
        assert_eq!(r.pending_count(), MAX_PENDING_REASSEMBLIES);
        // Stale entries are dropped once the timeout passes.
        let later = now + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
        let f = fragment_packet(999, &[0u8; 3_000]).unwrap();
        r.absorb(addr(500), false, &f[0], later);
        assert_eq!(r.pending_count(), 1);
    }

    #[test]
    fn real_udp_1rtt_datagram_and_reliable_ack_retirement() {
        let timeout = Duration::from_millis(500);
        let mut node_a = UdpQuicEndpoint::bind_loopback(0x1001, timeout).unwrap();
        let mut node_b = UdpQuicEndpoint::bind_loopback(0x2002, timeout).unwrap();
        let addr_b = node_b.local_addr();
        let addr_a = node_a.local_addr();

        // 1. Send reliable Share-DAG frame from A -> B:
        let gossip = WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: b"epoch-0-share-vertex".to_vec(),
        };
        node_a.send_reliable(addr_b, &gossip).unwrap();
        assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

        // B receives reliable frame and auto-sends ACK back to A:
        let (from, rx_pkt) = node_b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(rx_pkt.frame.unwrap(), gossip);

        // A receives B's ACK and retires `unacked_reliable` down to 0!
        let (_, ack_pkt) = node_a.recv_packet().unwrap();
        assert!(ack_pkt.frame.is_none());
        assert_eq!(node_a.pending_reliable_count(&addr_b), 0);
    }

    #[test]
    fn dropped_reliable_packet_never_evicted_by_1rtt_or_subsequent_reliable_until_retransmitted() {
        let timeout = Duration::from_millis(200);
        let mut node_a = UdpQuicEndpoint::bind_loopback(0xa11ce, timeout).unwrap();
        let mut node_b = UdpQuicEndpoint::bind_loopback(0xb0b02, timeout).unwrap();
        let addr_a = node_a.local_addr();
        let addr_b = node_b.local_addr();

        // Establish bilateral connection IDs with an initial 1-RTT ping so `remote_connection_id` is locked:
        let warmup = WireFrame {
            channel: ChannelTag::FastPathRequest,
            payload: b"warmup".to_vec(),
        };
        node_b.send_1rtt_datagram(addr_a, &warmup).unwrap();
        let (_, rx_warm) = node_a.recv_packet().unwrap();
        assert_eq!(rx_warm.frame.unwrap(), warmup);

        // Packet #1 (reliable seq = 1): send to a blackhole sink port so it is DROPPED on the wire,
        // then transplant its `unacked_reliable` state onto `addr_b` (simulating a dropped UDP datagram!):
        let rel_1 = WireFrame {
            channel: ChannelTag::BftDagVertex,
            payload: b"reliable-vertex-1-dropped".to_vec(),
        };
        let rel_2_1rtt = WireFrame {
            channel: ChannelTag::FastPathVote,
            payload: b"unreliable-1rtt-packet-2".to_vec(),
        };
        let rel_3 = WireFrame {
            channel: ChannelTag::BftDagVertex,
            payload: b"reliable-vertex-2-delivered-out-of-order".to_vec(),
        };

        // Stage reliable seq #1 in `node_a`'s session for `addr_b` without delivering to `node_b`:
        {
            let sess_a = node_a.peers.get_mut(&addr_b).unwrap();
            sess_a.next_reliable_seq = 1;
            sess_a.unacked_reliable.insert(
                1,
                UnackedReliableFrame {
                    encoded_frame: rel_1.encode(),
                    retries: 0,
                },
            );
        }
        assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

        // Packet #2: 1-RTT unreliable datagram delivered A -> B (and B sends a 1-RTT reply back to A):
        node_a.send_1rtt_datagram(addr_b, &rel_2_1rtt).unwrap();
        let (from, pkt2) = node_b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert!(!pkt2.reliable);
        assert_eq!(pkt2.frame.unwrap(), rel_2_1rtt);

        node_b.send_1rtt_datagram(addr_a, &warmup).unwrap();
        let _ = node_a.recv_packet().unwrap();
        // Reliable #1 MUST still be unacknowledged!
        assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

        // Packet #3: Subsequent reliable frame (`reliable_seq = 2`) delivered A -> B while #1 is still missing!
        let seq2 = node_a.send_reliable(addr_b, &rel_3).unwrap();
        assert_eq!(seq2, 2);
        assert_eq!(node_a.pending_reliable_count(&addr_b), 2);

        let (_, pkt3) = node_b.recv_packet().unwrap();
        assert!(pkt3.reliable);
        assert_eq!(pkt3.packet_number, 2);
        assert_eq!(pkt3.frame.unwrap(), rel_3);

        // Node B auto-sends ACK with `ack_largest = 0` and SACK bit 0 (`seq = 2`) set!
        let (_, sack_pkt) = node_a.recv_packet().unwrap();
        assert!(sack_pkt.frame.is_none());
        assert_eq!(sack_pkt.ack_largest, 0);
        assert_eq!(sack_pkt.sack_bitmask, 0x01);

        // Reliable #2 was selectively ACKed, while dropped reliable #1 MUST REMAIN in `unacked_reliable`!
        assert_eq!(node_a.pending_reliable_count(&addr_b), 1);
        assert!(node_a.peers[&addr_b].unacked_reliable.contains_key(&1));

        // Blind spoofed ACKs (from a random IP or with wrong `connection_id`) CANNOT wipe #1:
        let spoof_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut spoof_ack = Vec::new();
        write_quic_header(&mut spoof_ack, FLAG_ACK_ONLY, 0xdead_beef, 1, 1, 0);
        spoof_sock.send_to(&spoof_ack, addr_a).unwrap();
        // Also send wrong `connection_id` from `node_b`'s actual socket:
        node_b.socket.send_to(&spoof_ack, addr_a).unwrap();
        assert!(node_a.recv_packet().is_err()); // both spoofed ACKs silently dropped, times out
        assert_eq!(node_a.pending_reliable_count(&addr_b), 1);

        // Now `retransmit_unacked()` resends ONLY reliable #1 (`resent == 1`):
        let resent = node_a.retransmit_unacked().unwrap();
        assert_eq!(resent, 1);

        // Node B receives retransmitted #1, advances contiguous watermark across 1..=2, and ACKs `ack_largest = 2`:
        let (_, rx_rel1) = node_b.recv_packet().unwrap();
        assert!(rx_rel1.reliable);
        assert_eq!(rx_rel1.packet_number, 1);
        assert_eq!(rx_rel1.frame.unwrap(), rel_1);

        let (_, final_ack) = node_a.recv_packet().unwrap();
        assert!(final_ack.frame.is_none());
        assert_eq!(final_ack.ack_largest, 2);
        assert_eq!(final_ack.sack_bitmask, 0);
        assert_eq!(node_a.pending_reliable_count(&addr_b), 0);
    }

    #[test]
    fn spoofed_xqf1_flood_from_200_random_ips_cannot_evict_established_peer_40kb_packet() {
        let mut peer_a = UdpQuicEndpoint::bind_loopback(0x3001, Duration::from_millis(60)).unwrap();
        let mut peer_b = UdpQuicEndpoint::bind_loopback(0x4002, Duration::from_millis(60)).unwrap();
        let (addr_a, addr_b) = (peer_a.local_addr(), peer_b.local_addr());

        // 1. Establish `peer_a` as an authenticated peer in `peer_b.peers`:
        let hello = WireFrame {
            channel: ChannelTag::P2pHandshake,
            payload: b"established-session".to_vec(),
        };
        peer_a.send_1rtt_datagram(addr_b, &hello).unwrap();
        let (from, rx_hello) = peer_b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(rx_hello.frame.unwrap(), hello);
        assert!(!peer_b.is_known_peer(&addr_a));
        peer_b.mark_peer_authenticated(addr_a);
        assert!(peer_b.is_known_peer(&addr_a));

        // 2. Build a 40 KB reliable packet from `peer_a`, split into `XQF1` fragments (~34 chunks),
        // and deliver the first half so it sits in-flight inside `peer_b.reassembler.known_pending`:
        let big_frame = WireFrame {
            channel: ChannelTag::FinalityCertificate,
            payload: (0..40_000usize).map(|i| ((i * 13) % 251) as u8).collect(),
        };
        let raw_quic = QuicPacket {
            connection_id: 0x3001,
            packet_number: 1,
            ack_largest: 0,
            sack_bitmask: 0,
            reliable: true,
            frame: Some(big_frame.clone()),
        }
        .encode(FLAG_RELIABLE);
        let frags = fragment_packet(0x7788_99aa, &raw_quic).unwrap();
        assert!(frags.len() > 30);
        let mid = frags.len() / 2;

        for f in &frags[..mid] {
            peer_a.socket.send_to(f, addr_b).unwrap();
        }
        // Drain first-half fragments into `peer_b`'s reassembler (times out once all `mid` chunks are absorbed):
        assert!(peer_b.recv_packet().is_err());
        assert_eq!(peer_b.reassembler.known_pending.len(), 1);

        // 3. Flood 200 spoofed `XQF1` fragments from 200 distinct random IPs while `peer_a`'s
        // 40 KB packet is still half-assembled in flight:
        let now = Instant::now();
        let spoof_frags = fragment_packet(0xdead_0001, &[0xaa; 8_000]).unwrap();
        for i in 0..200u16 {
            let spoof_ip = SocketAddr::from(([198, 51, 100, (i % 250) as u8], 20_000 + i));
            assert!(!peer_b.is_known_peer(&spoof_ip));
            assert!(
                peer_b
                    .reassembler
                    .absorb(spoof_ip, false, &spoof_frags[0], now)
                    .is_none()
            );
        }
        assert_eq!(
            peer_b.reassembler.unknown_pending.len(),
            MAX_UNKNOWN_PEER_REASSEMBLIES
        );
        // `peer_a`'s half-assembled 40 KB packet in `known_pending` was NEVER evicted!
        assert_eq!(peer_b.reassembler.known_pending.len(), 1);

        // 4. Deliver the remaining fragments of `peer_a`'s 40 KB packet and verify full reassembly:
        for f in &frags[mid..] {
            peer_a.socket.send_to(f, addr_b).unwrap();
        }
        let (rx_src, rx_big) = peer_b.recv_packet().unwrap();
        assert_eq!(rx_src, addr_a);
        assert!(rx_big.reliable);
        assert_eq!(rx_big.frame.unwrap(), big_frame);
        assert_eq!(peer_b.reassembler.known_pending.len(), 0);
    }

    #[test]
    fn stateless_cookie_guard_rotates_and_peer_table_is_capped() {
        let guard = StatelessCookieGuard::with_rotation_window(Duration::from_secs(60));
        let client_a: SocketAddr = "203.0.113.42:51000".parse().unwrap();
        let client_b: SocketAddr = "203.0.113.42:51001".parse().unwrap();
        let t0 = Instant::now();

        let c0 = guard.cookie_for_at(client_a, t0);
        assert!(guard.verify_cookie_at(client_a, &c0, t0));
        assert!(!guard.verify_cookie_at(client_b, &c0, t0));

        // Still valid in the next 60s window (via `previous_secret`):
        let t1 = t0 + Duration::from_secs(61);
        let c1 = guard.cookie_for_at(client_a, t1);
        assert_ne!(c0, c1);
        assert!(guard.verify_cookie_at(client_a, &c0, t1));
        assert!(guard.verify_cookie_at(client_a, &c1, t1));

        // Expired after 2 full windows (`122s`):
        let t2 = t0 + Duration::from_secs(122);
        assert!(!guard.verify_cookie_at(client_a, &c0, t2));
        assert!(guard.verify_cookie_at(client_a, &c1, t2));

        // Verify `MAX_TRACKED_PEERS` cap evicts idle entries while keeping peers with `unacked_reliable`:
        let mut ep = UdpQuicEndpoint::bind_loopback(0x9999, Duration::from_millis(50)).unwrap();
        let pinned_peer = SocketAddr::from(([198, 51, 100, 1], 9000));
        let mut pinned_session = PeerSession::new(t0);
        pinned_session.established = true;
        pinned_session.unacked_reliable.insert(
            1,
            UnackedReliableFrame {
                encoded_frame: vec![1, 2, 3],
                retries: 0,
            },
        );
        ep.peers.insert(pinned_peer, pinned_session);

        for i in 1..(MAX_TRACKED_PEERS + 32) {
            let ip_c = ((i >> 8) & 0xff) as u8;
            let ip_d = (i & 0xff) as u8;
            let p = SocketAddr::from(([203, 0, ip_c, ip_d], 10_000 + (i as u16 % 5000)));
            assert!(ep.ensure_peer_capacity(p));
            ep.peers
                .insert(p, PeerSession::new(t0 + Duration::from_micros(i as u64)));
        }
        assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);
        assert!(ep.peers.contains_key(&pinned_peer));
    }

    #[test]
    fn unauthenticated_peers_evict_first_and_dead_reliable_flows_cap_and_expire() {
        let timeout = Duration::from_millis(50);
        let mut ep = UdpQuicEndpoint::bind_loopback(0x5001, timeout).unwrap();
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_peer = sink.local_addr().unwrap();

        let frame = WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: b"bounded-reliable-flow".to_vec(),
        };

        // 1. Outbound traffic alone never marks a peer authenticated (`established == false`).
        for seq in 1..=(MAX_UNACKED_RELIABLE_PER_PEER as u64) {
            assert_eq!(ep.send_reliable(dead_peer, &frame).unwrap(), seq);
        }
        assert!(!ep.is_known_peer(&dead_peer));
        assert_eq!(
            ep.pending_reliable_count(&dead_peer),
            MAX_UNACKED_RELIABLE_PER_PEER
        );

        // 2. The 129th unacked reliable packet to the same peer is refused cleanly.
        assert_eq!(
            ep.send_reliable(dead_peer, &frame).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            ep.pending_reliable_count(&dead_peer),
            MAX_UNACKED_RELIABLE_PER_PEER
        );

        // 3. After `MAX_RELIABLE_RETRIES` retransmissions, dead peer frames are dropped so
        // they stop retransmitting forever and unlock peer-table eviction.
        for _ in 0..MAX_RELIABLE_RETRIES {
            assert_eq!(
                ep.retransmit_unacked().unwrap(),
                MAX_UNACKED_RELIABLE_PER_PEER
            );
        }
        assert_eq!(ep.pending_reliable_count(&dead_peer), 0);
        assert_eq!(ep.retransmit_unacked().unwrap(), 0);

        // 4. Authenticated peers survive spoofed-IP table pressure while unauthenticated entries evict.
        let auth_peer = SocketAddr::from(([8, 8, 8, 8], 9501));
        ep.mark_peer_authenticated(auth_peer);
        assert!(ep.is_known_peer(&auth_peer));
        for i in 0..(MAX_TRACKED_PEERS + 64) {
            let spoof = SocketAddr::from(([1, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 1], 9999));
            assert!(ep.ensure_peer_capacity(spoof));
            ep.peers.insert(spoof, PeerSession::new(Instant::now()));
        }
        assert!(ep.is_known_peer(&auth_peer));
        assert!(!ep.peers.contains_key(&dead_peer));
    }
}
