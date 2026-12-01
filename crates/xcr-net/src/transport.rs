//! Real OS `std::net::UdpSocket` QUIC-style Multiplexed Datagram & Reliable Stream Transport.
//!
//! Provides two concurrent delivery modes over UDP without head-of-line blocking:
//! 1. **Unreliable 1-RTT Datagrams (`FLAG_DATAGRAM_1RTT`):** Zero-handshake-overhead quorum fanout
//!    for `FastPathRequest` and `FastPathVote` packets (~150-250 ms WAN target).
//! 2. **ACK-Tracked Reliable Frames (`FLAG_RELIABLE` + `FLAG_ACK_ONLY`):** Monotonic packet numbers,
//!    piggybacked `largest_acked` watermarks, and deterministic retransmission queues for
//!    `ShareDagGossip` and `BftDagVertex` dissemination.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::{ChannelTag, WireFrame};

/// 4-byte transport header magic (`"XQ01"`).
pub const QUIC_UDP_MAGIC: [u8; 4] = *b"XQ01";

const FLAG_DATAGRAM_1RTT: u8 = 0x01;
const FLAG_RELIABLE: u8 = 0x02;
const FLAG_ACK_ONLY: u8 = 0x04;

const HEADER_LEN: usize = 29; // 4 magic + 1 flags + 8 conn_id + 8 pkt_num + 8 ack_largest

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
/// Incomplete reassemblies kept per sending address, and in total (bounds memory to about
/// `MAX_PENDING_REASSEMBLIES * MAX_FRAGMENTED_PACKET_BYTES` = 8 MiB).
const MAX_PENDING_PER_PEER: usize = 8;
const MAX_PENDING_REASSEMBLIES: usize = 64;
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

/// Bounded reassembly of `XQF1` fragments keyed by `(sender, message id)`.
#[derive(Default)]
struct Reassembler {
    pending: HashMap<(SocketAddr, u64), Reassembly>,
}

impl Reassembler {
    /// Absorbs one fragment datagram; returns the whole packet once its last fragment arrives.
    /// Malformed, inconsistent, duplicate and over-limit fragments are ignored.
    fn absorb(&mut self, src: SocketAddr, datagram: &[u8], now: Instant) -> Option<Vec<u8>> {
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

        self.pending
            .retain(|_, r| now.duration_since(r.started) < REASSEMBLY_TIMEOUT);
        let key = (src, message_id);
        if !self.pending.contains_key(&key) {
            self.make_room_for(src);
            self.pending.insert(
                key,
                Reassembly {
                    parts: vec![None; count],
                    received: 0,
                    started: now,
                },
            );
        }
        let entry = self.pending.get_mut(&key)?;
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
        let done = self.pending.remove(&key)?;
        let mut packet = Vec::with_capacity(count * FRAG_CHUNK_BYTES);
        for part in done.parts {
            packet.extend_from_slice(&part?);
        }
        Some(packet)
    }

    /// Evicts the oldest incomplete reassembly from `src` (or overall) when a limit is reached.
    fn make_room_for(&mut self, src: SocketAddr) {
        let from_src = self.pending.keys().filter(|(a, _)| *a == src).count();
        let evict = if from_src >= MAX_PENDING_PER_PEER {
            self.oldest(|(a, _)| *a == src)
        } else if self.pending.len() >= MAX_PENDING_REASSEMBLIES {
            self.oldest(|_| true)
        } else {
            None
        };
        if let Some(k) = evict {
            self.pending.remove(&k);
        }
    }

    fn oldest(&self, pick: impl Fn(&(SocketAddr, u64)) -> bool) -> Option<(SocketAddr, u64)> {
        self.pending
            .iter()
            .filter(|(k, _)| pick(k))
            .min_by_key(|(_, r)| r.started)
            .map(|(k, _)| *k)
    }

    #[cfg(test)]
    fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

#[inline]
fn write_quic_header(
    out: &mut Vec<u8>,
    flags: u8,
    connection_id: u64,
    packet_number: u64,
    ack_largest: u64,
) {
    out.extend_from_slice(&QUIC_UDP_MAGIC);
    out.push(flags);
    out.extend_from_slice(&connection_id.to_le_bytes());
    out.extend_from_slice(&packet_number.to_le_bytes());
    out.extend_from_slice(&ack_largest.to_le_bytes());
}

/// Decoded QUIC-style UDP transport packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicPacket {
    pub connection_id: u64,
    pub packet_number: u64,
    pub ack_largest: u64,
    pub reliable: bool,
    pub frame: Option<WireFrame>, // `None` for pure standalone ACK packets
}

impl QuicPacket {
    pub fn encode(&self, flags: u8) -> Vec<u8> {
        let frame_cap = self.frame.as_ref().map_or(0, |f| 18 + f.payload.len());
        let mut out = Vec::with_capacity(HEADER_LEN + frame_cap);
        write_quic_header(
            &mut out,
            flags,
            self.connection_id,
            self.packet_number,
            self.ack_largest,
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
        let connection_id = u64::from_le_bytes(raw[5..13].try_into().ok()?);
        let packet_number = u64::from_le_bytes(raw[13..21].try_into().ok()?);
        let ack_largest = u64::from_le_bytes(raw[21..29].try_into().ok()?);

        let frame = if flags & FLAG_ACK_ONLY != 0 {
            if raw.len() != HEADER_LEN {
                return None;
            }
            None
        } else {
            Some(WireFrame::decode(&raw[HEADER_LEN..])?)
        };

        Some((
            flags,
            Self {
                connection_id,
                packet_number,
                ack_largest,
                reliable: (flags & FLAG_RELIABLE) != 0,
                frame,
            },
        ))
    }
}

#[derive(Default)]
struct PeerSession {
    next_packet_number: u64,
    largest_received: u64,
    unacked_reliable: BTreeMap<u64, Vec<u8>>,
}

/// Multiplexed UDP endpoint supporting 1-RTT quorum datagrams and ACK-tracked reliable frames.
pub struct UdpQuicEndpoint {
    socket: UdpSocket,
    local_addr: SocketAddr,
    connection_id: u64,
    peers: HashMap<SocketAddr, PeerSession>,
    tx_buf: Vec<u8>,
    rx_buf: Box<[u8; 65_535]>,
    next_fragment_id: u64,
    reassembler: Reassembler,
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

    /// Lets this endpoint send to a broadcast address, for finding nodes on the local network.
    pub fn set_broadcast(&self, on: bool) -> io::Result<()> {
        self.socket.set_broadcast(on)
    }

    /// Encodes and sends a 1-RTT UDP datagram directly into the endpoint's reusable `tx_buf`
    /// without allocating a `WireFrame` or cloning `payload`.
    pub fn send_1rtt_raw(
        &mut self,
        peer: SocketAddr,
        channel: ChannelTag,
        payload: &[u8],
    ) -> io::Result<u64> {
        let session = self.peers.entry(peer).or_default();
        session.next_packet_number += 1;
        let pkt_num = session.next_packet_number;
        let ack_largest = session.largest_received;

        self.tx_buf.clear();
        self.tx_buf.reserve(HEADER_LEN + 18 + payload.len());
        write_quic_header(
            &mut self.tx_buf,
            FLAG_DATAGRAM_1RTT,
            self.connection_id,
            pkt_num,
            ack_largest,
        );
        WireFrame::encode_raw_into(channel, payload, &mut self.tx_buf);
        send_packet(&self.socket, &mut self.next_fragment_id, &self.tx_buf, peer)?;
        Ok(pkt_num)
    }

    /// Sends a zero-head-of-line-blocking 1-RTT UDP datagram (`FastPathRequest` / `FastPathVote`).
    pub fn send_1rtt_datagram(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        self.send_1rtt_raw(peer, frame.channel, &frame.payload)
    }

    /// Sends a reliable frame and retains it in `unacked_reliable` until acknowledged by `peer`.
    pub fn send_reliable(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        let session = self.peers.entry(peer).or_default();
        session.next_packet_number += 1;
        let pkt_num = session.next_packet_number;
        let ack_largest = session.largest_received;

        let mut bytes = Vec::with_capacity(HEADER_LEN + 18 + frame.payload.len());
        write_quic_header(
            &mut bytes,
            FLAG_RELIABLE,
            self.connection_id,
            pkt_num,
            ack_largest,
        );
        WireFrame::encode_raw_into(frame.channel, &frame.payload, &mut bytes);
        send_packet(&self.socket, &mut self.next_fragment_id, &bytes, peer)?;
        session.unacked_reliable.insert(pkt_num, bytes);
        Ok(pkt_num)
    }

    /// Retransmits all currently unacknowledged reliable packets across peers.
    pub fn retransmit_unacked(&mut self) -> io::Result<usize> {
        let mut resent = 0usize;
        for (&peer, session) in &self.peers {
            for raw in session.unacked_reliable.values() {
                send_packet(&self.socket, &mut self.next_fragment_id, raw, peer)?;
                resent += 1;
            }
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

    /// Receives and authenticates the next UDP packet, automatically retiring ACKed reliable packets
    /// and replying with a standalone ACK when a reliable frame arrives.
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
            let decoded = if self.rx_buf[..len].starts_with(&FRAG_MAGIC) {
                let fragment = self.rx_buf[..len].to_vec();
                match self.reassembler.absorb(src, &fragment, Instant::now()) {
                    Some(packet) => QuicPacket::decode(&packet),
                    None => continue, // more fragments to come, or a fragment we ignore
                }
            } else {
                QuicPacket::decode(&self.rx_buf[..len])
            };
            let Some((flags, pkt)) = decoded else {
                continue; // Drop malformed or unauthenticated datagrams silently
            };

            let session = self.peers.entry(src).or_default();
            if pkt.packet_number > session.largest_received {
                session.largest_received = pkt.packet_number;
            }
            // Retire all reliable packets `<= pkt.ack_largest`:
            if let Some((&first_num, _)) = session.unacked_reliable.first_key_value()
                && first_num <= pkt.ack_largest
            {
                if session
                    .unacked_reliable
                    .last_key_value()
                    .is_some_and(|(&last_num, _)| last_num <= pkt.ack_largest)
                {
                    session.unacked_reliable.clear();
                } else {
                    session.unacked_reliable =
                        session.unacked_reliable.split_off(&(pkt.ack_largest + 1));
                }
            }

            if (flags & FLAG_RELIABLE) != 0 {
                session.next_packet_number += 1;
                let mut ack_bytes = [0u8; HEADER_LEN];
                ack_bytes[0..4].copy_from_slice(&QUIC_UDP_MAGIC);
                ack_bytes[4] = FLAG_ACK_ONLY;
                ack_bytes[5..13].copy_from_slice(&self.connection_id.to_le_bytes());
                ack_bytes[13..21].copy_from_slice(&session.next_packet_number.to_le_bytes());
                ack_bytes[21..29].copy_from_slice(&session.largest_received.to_le_bytes());
                let _ = self.socket.send_to(&ack_bytes, src);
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
            out = r.absorb(addr(1), &frags[i], now).or(out);
        }
        assert_eq!(out.as_deref(), Some(&packet[..]));
        // The duplicate that arrived after completion opens a stale entry, which simply expires.
        assert_eq!(r.pending_count(), 1);
        r.pending.clear();

        // The same message id from another sender is kept apart.
        let other = fragment_packet(42, &[9u8; 3_000]).unwrap();
        assert!(r.absorb(addr(2), &other[0], now).is_none());
        assert!(r.absorb(addr(1), &frags[0], now).is_none());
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
            assert!(r.absorb(addr(1), f, now).is_none());
        }
        assert_eq!(r.pending_count(), 0);

        // A fragment claiming a different count than its message's first fragment is dropped.
        assert!(r.absorb(addr(1), &frags[0], now).is_none());
        let mut wrong_count = frags[1].clone();
        wrong_count[14..16].copy_from_slice(&9u16.to_le_bytes());
        assert!(r.absorb(addr(1), &wrong_count, now).is_none());
        assert!(r.absorb(addr(1), &frags[1], now).is_none());
        let (last, middle) = frags[2..].split_last().unwrap();
        for f in middle {
            assert!(r.absorb(addr(1), f, now).is_none());
        }
        assert_eq!(
            r.absorb(addr(1), last, now).as_deref(),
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
            r.absorb(addr(1), &f[0], now);
        }
        assert_eq!(r.pending_count(), MAX_PENDING_PER_PEER);
        // Many senders together are capped at MAX_PENDING_REASSEMBLIES.
        for port in 2..200u16 {
            let f = fragment_packet(1, &[0u8; 3_000]).unwrap();
            r.absorb(addr(port), &f[0], now);
        }
        assert_eq!(r.pending_count(), MAX_PENDING_REASSEMBLIES);
        // Stale entries are dropped once the timeout passes.
        let later = now + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
        let f = fragment_packet(999, &[0u8; 3_000]).unwrap();
        r.absorb(addr(500), &f[0], later);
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
}
