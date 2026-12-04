// SPDX-License-Identifier: Apache-2.0

//! The UDP endpoint: socket, receive thread, peer table and the send and receive paths.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use std::{io, thread};

use crate::transport::fragments::{FRAG_MAGIC, Reassembler, send_packet};
use crate::transport::packet::{QuicPacket, write_quic_header};
use crate::transport::retry_cookie::StatelessCookieGuard;
use crate::transport::session::{PeerSession, UnackedReliableFrame};
use crate::transport::{
    FLAG_ACK_ONLY, FLAG_DATAGRAM_1RTT, FLAG_RELIABLE, HEADER_LEN,
    MAX_OUT_OF_ORDER_RELIABLE_PER_PEER, MAX_RELIABLE_RETRIES, MAX_TRACKED_PEERS,
    MAX_UNACKED_RELIABLE_PER_PEER, SACK_EXT_LEN,
};
use crate::{ChannelTag, WireFrame};

/// Multiplexed UDP endpoint supporting 1-RTT quorum datagrams and SACK-tracked reliable frames.
pub struct UdpQuicEndpoint {
    pub(super) socket: UdpSocket,
    local_addr: SocketAddr,
    connection_id: u64,
    pub(super) peers: HashMap<SocketAddr, PeerSession>,
    tx_buf: Vec<u8>,
    rx_buf: Box<[u8; 65_535]>,
    next_fragment_id: u64,
    pub(super) reassembler: Reassembler,
    cookie_guard: StatelessCookieGuard,
    receiver: Option<ReceiveThread>,
}

/// Datagrams the most a receive thread queues before it drops new ones (about 20 MB of
/// full-size datagrams, far more than an operating-system socket buffer holds).
pub(crate) const RECEIVE_QUEUE_DATAGRAMS: usize = 16_384;

/// A thread that drains the socket into a queue as fast as datagrams arrive, so bursts
/// aren't lost in the operating system's small socket buffer (64 KB by default on Windows)
/// while the caller is busy. See [`UdpQuicEndpoint::spawn_receive_thread`].
pub(crate) struct ReceiveThread {
    pub(super) rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    pub(super) queued: Arc<AtomicUsize>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) read_timeout: Duration,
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

    /// Protects `peer` from eviction when the peer table is full, or lifts that protection.
    /// A node protects the few long-standing outbound peers it keeps as anchors, so a flood of
    /// new peers, authenticated or not, cannot push them out. Protecting a peer not yet in the
    /// table adds it if there is room. Returns whether `peer` is now protected.
    pub fn set_peer_protected(&mut self, peer: SocketAddr, protected: bool) -> bool {
        if !protected {
            if let Some(session) = self.peers.get_mut(&peer) {
                session.protected = false;
            }
            return false;
        }
        if !Self::is_unicast_peer(&peer) || !self.ensure_peer_capacity(peer) {
            return false;
        }
        self.peers
            .entry(peer)
            .or_insert_with(|| PeerSession::new(Instant::now()))
            .protected = true;
        true
    }

    pub(super) fn is_known_peer(&self, src: &SocketAddr) -> bool {
        self.peers.get(src).is_some_and(|s| s.established)
    }

    /// Ensures `peer` can be inserted into `self.peers` without exceeding [`MAX_TRACKED_PEERS`],
    /// evicting the oldest idle session whose `unacked_reliable` queue is empty: an
    /// unauthenticated one first. A protected peer is never evicted.
    pub(super) fn ensure_peer_capacity(&mut self, peer: SocketAddr) -> bool {
        if self.peers.contains_key(&peer) || self.peers.len() < MAX_TRACKED_PEERS {
            return true;
        }
        let candidate = self
            .peers
            .iter()
            .filter(|(_, s)| s.unacked_reliable.is_empty() && !s.established && !s.protected)
            .min_by_key(|(_, s)| s.last_active)
            .map(|(addr, _)| *addr)
            .or_else(|| {
                self.peers
                    .iter()
                    .filter(|(_, s)| s.unacked_reliable.is_empty() && !s.protected)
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
