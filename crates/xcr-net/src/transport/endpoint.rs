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
use crate::transport::session::PeerSession;
use crate::transport::{HEADER_LEN, MAX_TRACKED_PEERS};
use crate::{ChannelTag, WireFrame};

/// UDP endpoint sending and receiving 1-RTT datagrams, fragmented when they don't fit one.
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
    /// evicting the oldest idle session: an unauthenticated one first. A protected peer is never
    /// evicted.
    pub(super) fn ensure_peer_capacity(&mut self, peer: SocketAddr) -> bool {
        if self.peers.contains_key(&peer) || self.peers.len() < MAX_TRACKED_PEERS {
            return true;
        }
        let oldest = |peers: &HashMap<SocketAddr, PeerSession>, any_established: bool| {
            peers
                .iter()
                .filter(|(_, s)| !s.protected && (any_established || !s.established))
                .min_by_key(|(_, s)| s.last_active)
                .map(|(addr, _)| *addr)
        };
        let candidate = oldest(&self.peers, false).or_else(|| oldest(&self.peers, true));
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
        let pkt_num = if Self::is_unicast_peer(&peer) && self.ensure_peer_capacity(peer) {
            let session = self
                .peers
                .entry(peer)
                .or_insert_with(|| PeerSession::new(now));
            session.last_active = now;
            session.next_1rtt_seq = session.next_1rtt_seq.wrapping_add(1);
            session.next_1rtt_seq
        } else {
            1
        };

        self.tx_buf.clear();
        self.tx_buf.reserve(HEADER_LEN + 18 + payload.len());
        write_quic_header(&mut self.tx_buf, self.connection_id, pkt_num);
        WireFrame::encode_raw_into(channel, payload, &mut self.tx_buf);
        send_packet(&self.socket, &mut self.next_fragment_id, &self.tx_buf, peer)?;
        Ok(pkt_num)
    }

    /// Sends a zero-head-of-line-blocking 1-RTT UDP datagram (`FastPathRequest` / `FastPathVote`).
    pub fn send_1rtt_datagram(&mut self, peer: SocketAddr, frame: &WireFrame) -> io::Result<u64> {
        self.send_1rtt_raw(peer, frame.channel, &frame.payload)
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

    /// Receives the next packet, reassembling fragments; malformed datagrams are dropped.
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
            let Some(pkt) = decoded else {
                continue; // Drop malformed datagrams silently
            };
            if !self.ensure_peer_capacity(src) {
                continue;
            }
            self.peers
                .entry(src)
                .or_insert_with(|| PeerSession::new(now))
                .last_active = now;
            return Ok((src, pkt));
        }
    }
}
