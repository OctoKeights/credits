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

//! The UDP endpoint: socket, receive thread, peer table and the send and receive paths.

use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use std::{io, thread};

use crate::transport::fragments::{
    FRAG_MAGIC, FragmentCookies, FragmentHeader, MAX_DATAGRAM_BYTES, REASSEMBLY_TIMEOUT,
    Reassembler, canonical_peer_addr, send_packet, send_to_peer,
};
use crate::transport::packet::{QuicPacket, write_quic_header};
use crate::transport::retry_cookie::{
    StatelessCookieGuard, decode_cookie_reply, decode_cookie_request, encode_cookie_reply,
    encode_cookie_request,
};
use crate::transport::session::PeerSession;
use crate::transport::{COOKIE_ROTATION_WINDOW, HEADER_LEN, MAX_TRACKED_PEERS};
use crate::{ChannelTag, WireFrame};

/// UDP endpoint sending and receiving 1-RTT datagrams, fragmented when they don't fit one.
pub struct UdpQuicEndpoint {
    pub(super) socket: UdpSocket,
    local_addr: SocketAddr,
    connection_id: u64,
    pub(super) peers: HashMap<SocketAddr, PeerSession>,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    next_fragment_id: u64,
    pub(crate) reassembler: Reassembler,
    pub(super) cookie_guard: StatelessCookieGuard,
    /// The last fragmented packet sent to each peer that isn't authenticated yet, so that when
    /// the peer answers it with a cookie (`XQR1`) it goes out again at once, with the cookie.
    pub(super) retry_stash: VecDeque<StashedPacket>,
    receiver: Option<ReceiveThread>,
}

pub(crate) struct StashedPacket {
    pub(super) peer: SocketAddr,
    pub(super) packet: Vec<u8>,
    pub(super) sent: Instant,
}

/// Most fragmented packets kept for sending again with a cookie, and their total size.
pub(crate) const MAX_STASHED_PACKETS: usize = 64;
pub(crate) const MAX_STASHED_BYTES: usize = 4 * 1024 * 1024;
/// How often a node asks one peer for a cookie at most.
pub(crate) const COOKIE_REQUEST_INTERVAL: Duration = Duration::from_secs(1);

/// Datagrams the most a receive thread queues before it drops new ones (about 20 MB of
/// full-size datagrams, far more than an operating-system socket buffer holds).
/// Anything longer than [`MAX_DATAGRAM_BYTES`] is dropped in the thread, before it is
/// copied onto this queue. The socket can deliver 65,535 bytes, and 16,384 of those
/// would be about a gigabyte, copied before the datagram cap or a cookie is checked.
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

/// Binds a UDP socket. An IPv6 socket is made dual-stack first: Windows creates one that
/// refuses an IPv4-mapped address, and [`crate::transport::fragments::wire_peer_addr`] writes
/// an IPv4 peer that way so a node bound to `[::]` can reach it. The flag has to be cleared
/// before the bind.
fn bind_udp(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    if bind_addr.is_ipv4() {
        return UdpSocket::bind(bind_addr);
    }
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = socket.set_only_v6(false);
    socket.bind(&bind_addr.into())?;
    Ok(UdpSocket::from(socket))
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
                            // Drop it here, not after the queue copy. No datagram this
                            // format sends is longer than one full packet, and a cookie
                            // request is exactly that long.
                            if len == 0 || len > MAX_DATAGRAM_BYTES {
                                continue;
                            }
                            thread_queued.fetch_add(1, Ordering::Relaxed);
                            let src = canonical_peer_addr(src);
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

    /// Datagrams waiting on the receive thread's queue, or 0 when that thread is not running.
    #[cfg(test)]
    pub(crate) fn receive_queue_len(&self) -> usize {
        self.receiver
            .as_ref()
            .map(|r| r.queued.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Binds to `bind_addr` (e.g. `127.0.0.1:9400` or `0.0.0.0:9400`) with `read_timeout`.
    pub fn bind(
        bind_addr: SocketAddr,
        connection_id: u64,
        read_timeout: Duration,
    ) -> io::Result<Self> {
        let socket = bind_udp(bind_addr)?;
        socket.set_read_timeout(Some(read_timeout))?;
        let local_addr = socket.local_addr()?;
        let rx_buf = vec![0u8; 65_535];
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
            retry_stash: VecDeque::new(),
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

    /// The cookie `peer` handed this endpoint, while it is certainly still valid there (it was
    /// received within one [`COOKIE_ROTATION_WINDOW`]); `None` means ask for one
    /// ([`Self::request_cookie`]). A handshake initiator echoes it in flight 1.
    pub fn peer_cookie(&self, peer: &SocketAddr) -> Option<[u8; 8]> {
        let (cookie, at) = self.peers.get(peer)?.send_cookie?;
        (at.elapsed() < COOKIE_ROTATION_WINDOW).then_some(cookie)
    }

    /// Asks `peer` for a return-routability cookie with one full-size datagram (`XQC1`), at
    /// most once per [`COOKIE_REQUEST_INTERVAL`]. The answer is taken in by
    /// [`Self::recv_packet`] and is then readable with [`Self::peer_cookie`]. Returns whether
    /// a request went out.
    pub fn request_cookie(&mut self, peer: SocketAddr) -> io::Result<bool> {
        if !Self::is_unicast_peer(&peer) || !self.ensure_peer_capacity(peer) {
            return Ok(false);
        }
        let now = Instant::now();
        let session = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerSession::new(now));
        if session
            .cookie_requested
            .is_some_and(|t| now.saturating_duration_since(t) < COOKIE_REQUEST_INTERVAL)
        {
            return Ok(false);
        }
        session.cookie_requested = Some(now);
        session.last_active = now;
        let request = encode_cookie_request(self.cookie_guard.cookie_for(peer));
        send_to_peer(&self.socket, self.local_addr.is_ipv6(), &request, peer)?;
        Ok(true)
    }

    /// Records the cookie `peer` handed us. Only called once the cookie came with proof that
    /// it answers something we sent (our own cookie echoed back).
    fn store_send_cookie(&mut self, peer: SocketAddr, cookie: [u8; 8], now: Instant) {
        if Self::is_unicast_peer(&peer) && self.ensure_peer_capacity(peer) {
            self.peers
                .entry(peer)
                .or_insert_with(|| PeerSession::new(now))
                .send_cookie = Some((cookie, now));
        }
    }

    fn fragment_cookies(&self, peer: SocketAddr) -> FragmentCookies {
        FragmentCookies {
            echo: self
                .peers
                .get(&peer)
                .and_then(|s| s.send_cookie)
                .map_or([0u8; 8], |(c, _)| c),
            ret: self.cookie_guard.cookie_for(peer),
        }
    }

    /// Keeps `packet` to send again once `peer` hands us a cookie: the latest one per peer,
    /// within [`MAX_STASHED_PACKETS`] and [`MAX_STASHED_BYTES`], the oldest going first.
    fn stash_for_retry(&mut self, peer: SocketAddr, packet: &[u8], now: Instant) {
        self.retry_stash.retain(|p| {
            p.peer != peer && now.saturating_duration_since(p.sent) < REASSEMBLY_TIMEOUT
        });
        let mut bytes: usize = self.retry_stash.iter().map(|p| p.packet.len()).sum();
        while !self.retry_stash.is_empty()
            && (self.retry_stash.len() >= MAX_STASHED_PACKETS
                || bytes + packet.len() > MAX_STASHED_BYTES)
        {
            if let Some(old) = self.retry_stash.pop_front() {
                bytes -= old.packet.len();
            }
        }
        if packet.len() <= MAX_STASHED_BYTES {
            self.retry_stash.push_back(StashedPacket {
                peer,
                packet: packet.to_vec(),
                sent: now,
            });
        }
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
        self.retry_stash.retain(|p| p.peer != peer);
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

    /// Whether this endpoint can send to `peer` at all: a unicast address of a family its socket
    /// speaks. An IPv4 socket can't reach an IPv6 peer; an IPv6 socket reaches IPv4 peers at their
    /// IPv4-mapped addresses. A multicast, broadcast or unspecified address is never a peer (an
    /// unspecified one would reach this very host).
    pub fn can_dial(&self, peer: &SocketAddr) -> bool {
        let family_ok = self.local_addr.is_ipv6() || canonical_peer_addr(*peer).is_ipv4();
        family_ok && peer.port() != 0 && Self::is_unicast_peer(&canonical_peer_addr(*peer))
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
        let cookies = if self.tx_buf.len() > MAX_DATAGRAM_BYTES {
            if !self.is_known_peer(&peer) {
                let packet = std::mem::take(&mut self.tx_buf);
                self.stash_for_retry(peer, &packet, now);
                self.tx_buf = packet;
            }
            self.fragment_cookies(peer)
        } else {
            FragmentCookies::default()
        };
        send_packet(
            &self.socket,
            self.local_addr.is_ipv6(),
            &mut self.next_fragment_id,
            &self.tx_buf,
            peer,
            cookies,
        )?;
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
    /// Cookie requests and replies are answered and taken in on the way.
    pub fn recv_packet(&mut self) -> io::Result<(SocketAddr, QuicPacket)> {
        loop {
            let (src, pkt, now) = if let Some(r) = &self.receiver {
                match r.rx.recv_timeout(r.read_timeout) {
                    Ok((datagram, src)) => {
                        r.queued.fetch_sub(1, Ordering::Relaxed);
                        let now = Instant::now();
                        (src, self.on_datagram(src, &datagram, now), now)
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(io::Error::other("UDP receive thread stopped"));
                    }
                }
            } else {
                let mut buf = std::mem::take(&mut self.rx_buf);
                let received = self.socket.recv_from(&mut buf);
                let out = match received {
                    Ok((len, src)) => {
                        let now = Instant::now();
                        let src = canonical_peer_addr(src);
                        Ok((src, self.on_datagram(src, &buf[..len], now), now))
                    }
                    Err(e) => Err(e),
                };
                self.rx_buf = buf;
                match out {
                    Ok(triple) => triple,
                    // On Windows, Winsock surfaces ICMP Port Unreachable from a closed remote UDP
                    // peer as `ConnectionReset` (WSAECONNRESET / 10054) on `recv_from`; ignore it.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e),
                }
            };
            let Some(pkt) = pkt else {
                continue;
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

    /// One datagram from `src`: a whole packet, the packet its last fragment completes, or
    /// `None` (more fragments to come, a cookie exchange handled here, or something dropped).
    ///
    /// A fragment from a sender that is not an authenticated peer is kept only if it echoes the
    /// cookie this endpoint hands `src`; it is checked before any reassembly state exists. A
    /// full-size first fragment without one is answered with a cookie (`XQR1`), which makes the
    /// sender send the packet again with it. A datagram over [`MAX_DATAGRAM_BYTES`] that isn't
    /// a fragment is dropped: no sender of this format sends one.
    pub(crate) fn on_datagram(
        &mut self,
        src: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Option<QuicPacket> {
        if let Some(requester_cookie) = decode_cookie_request(datagram) {
            let reply =
                encode_cookie_reply(requester_cookie, self.cookie_guard.cookie_for_at(src, now));
            let _ = send_to_peer(&self.socket, self.local_addr.is_ipv6(), &reply, src);
            return None;
        }
        if let Some((echo, cookie)) = decode_cookie_reply(datagram) {
            self.on_cookie_reply(src, echo, cookie, now);
            return None;
        }
        if datagram.starts_with(&FRAG_MAGIC) {
            let header = FragmentHeader::parse(datagram)?;
            let known = self.is_known_peer(&src);
            let stored = self
                .peers
                .get(&src)
                .and_then(|s| s.send_cookie)
                .map(|(c, _)| c);
            if !known || stored != Some(header.cookies.ret) {
                if self
                    .cookie_guard
                    .verify_cookie_at(src, &header.cookies.echo, now)
                {
                    if stored != Some(header.cookies.ret) {
                        self.store_send_cookie(src, header.cookies.ret, now);
                    }
                } else if !known {
                    if header.index == 0 && datagram.len() == MAX_DATAGRAM_BYTES {
                        let reply = encode_cookie_reply(
                            header.cookies.ret,
                            self.cookie_guard.cookie_for_at(src, now),
                        );
                        let _ = send_to_peer(&self.socket, self.local_addr.is_ipv6(), &reply, src);
                    }
                    return None;
                }
            }
            let packet = self.reassembler.absorb(src, known, datagram, now)?;
            return QuicPacket::decode(&packet);
        }
        if datagram.len() > MAX_DATAGRAM_BYTES {
            return None;
        }
        QuicPacket::decode(datagram)
    }

    /// A cookie from `src`, valid only if it echoes the cookie we hand `src`: proof that it
    /// answers a request or fragment we sent there. The packet kept for `src`, if any, goes out
    /// again at once with the new cookie.
    fn on_cookie_reply(&mut self, src: SocketAddr, echo: [u8; 8], cookie: [u8; 8], now: Instant) {
        if !self.cookie_guard.verify_cookie_at(src, &echo, now) {
            return;
        }
        self.store_send_cookie(src, cookie, now);
        if let Some(i) = self.retry_stash.iter().position(|p| p.peer == src)
            && let Some(stashed) = self.retry_stash.remove(i)
            && now.saturating_duration_since(stashed.sent) < REASSEMBLY_TIMEOUT
        {
            let cookies = self.fragment_cookies(src);
            let _ = send_packet(
                &self.socket,
                self.local_addr.is_ipv6(),
                &mut self.next_fragment_id,
                &stashed.packet,
                src,
                cookies,
            );
        }
    }
}
