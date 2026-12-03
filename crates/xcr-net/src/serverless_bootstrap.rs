// SPDX-License-Identifier: Apache-2.0

//! **100% Serverless Cold Peer Discovery & NAT Traversal (`Stage 1` Open-Internet Bootstrap)**.
//!
//! Eliminates all reliance on Credits-operated seed servers, DNS records, or central relays:
//! 1. **Rotating Daily Mainline DHT Rendezvous (`BEP-5` KRPC):** Nodes derive a deterministic
//!    20-byte `info_hash` from `(chain_id, run, utc_day)` and exchange compact 6-byte peer records
//!    over the global multi-million-node BitTorrent Mainline Kademlia DHT.
//! 2. **Zero-Internet Local LAN Multicast Rendezvous (`239.255.88.67:9509`):** Non-blocking UDP
//!    multicast/local beacon (`LanRendezvousBeacon`) bound cryptographically to `(chain_id, run)`
//!    so laptops/phones on any Wi-Fi or Ethernet LAN discover each other with zero internet access.
//! 3. **2-Packet UDP Hole-Punching Coordinator (`HolePunchPlan` / `HolePunchRelay`):** Pairs with
//!    [`NatDetector`] (`EndpointIndependentCone` / `PublicDirect`) so two home-NAT nodes sharing
//!    any common public peer exchange simultaneous 2-packet punch probes to open a direct P2P path.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{
    Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs, UdpSocket,
};
use std::time::{Duration, Instant};

use xcr_crypto::{ct_eq_slice, domain_hash, os_random_fill};
use xcr_types::Address;

use crate::dht::{NatDetector, NatTopology, PeerDescriptor};
use crate::{ChannelTag, UdpQuicEndpoint};

/// Seconds per UTC day (`86,400`), rotating the global Mainline DHT rendezvous topic every 24 hours.
pub const SECONDS_PER_UTC_DAY: u64 = 86_400;

/// Standard public BitTorrent Mainline DHT bootstrap routers (independent global DHT infrastructure).
pub const PUBLIC_MAINLINE_DHT_ROUTERS: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
];

/// Administratively scoped IPv4 multicast address (`239.255.88.67`, `'X' = 88, 'C' = 67`) for LAN rendezvous.
pub const LAN_RENDEZVOUS_MULTICAST_IPV4: Ipv4Addr = Ipv4Addr::new(239, 255, 88, 67);
/// Default UDP port for local LAN multicast peer discovery (`9509`).
pub const LAN_RENDEZVOUS_PORT: u16 = 9_509;
/// 4-byte wire magic for local LAN rendezvous frames (`"XCL1"`).
pub const LAN_RENDEZVOUS_MAGIC: [u8; 4] = *b"XCL1";

const LAN_FRAME_LEN: usize = 102; // 4 magic + 16 chain_tag + 32 addr + 32 x25519 + 2 port + 8 nonce + 8 mac
const HOLE_PUNCH_PLAN_MAGIC: [u8; 4] = *b"XCHP";
const HOLE_PUNCH_PROBE_MAGIC: [u8; 4] = *b"XCPP";
const MAX_KRPC_PACKET_BYTES: usize = 8_192;
const MAX_BENCODE_DEPTH: usize = 16;
const MAX_BENCODE_ITEMS: usize = 512;

// =============================================================================================
// 1. Deterministic Rotating 20-Byte Mainline DHT Rendezvous `info_hash`
// =============================================================================================

/// Deterministically derives the 20-byte BEP-5 `info_hash` for `(chain_id, run, utc_day)`.
#[must_use]
pub fn rendezvous_info_hash(chain_id: &str, run: u32, utc_day: u64) -> [u8; 20] {
    let digest = domain_hash(
        "XCR.SERVERLESS.DHT_RENDEZVOUS.V1",
        &[
            chain_id.as_bytes(),
            &run.to_le_bytes(),
            &utc_day.to_le_bytes(),
        ],
    );
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest.0[..20]);
    out
}

/// Returns `[current_utc_day_hash, previous_utc_day_hash]` so peers across UTC midnight boundaries
/// or minor clock skews still find each other on the Mainline DHT.
#[must_use]
pub fn active_rendezvous_info_hashes(
    chain_id: &str,
    run: u32,
    unix_timestamp_secs: u64,
) -> [[u8; 20]; 2] {
    let utc_day = unix_timestamp_secs / SECONDS_PER_UTC_DAY;
    [
        rendezvous_info_hash(chain_id, run, utc_day),
        rendezvous_info_hash(chain_id, run, utc_day.saturating_sub(1)),
    ]
}

// =============================================================================================
// 2. Safe-Rust BitTorrent Mainline DHT (`BEP-5`) KRPC Bencode Codec & Non-Blocking Query Helper
// =============================================================================================

/// Compact 26-byte BEP-5 IPv4 DHT routing contact (`[node_id: 20B][ipv4: 4B][port_be: 2B]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainlineDhtNode {
    pub node_id: [u8; 20],
    pub addr: SocketAddrV4,
}

/// Extracted peer endpoints, closer Kademlia DHT contacts, and announce write token from a KRPC packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KrpcDecodedResponse {
    pub tx_id: Vec<u8>,
    pub query_method: Option<String>,
    pub responder_id: Option<[u8; 20]>,
    pub target_or_info_hash: Option<[u8; 20]>,
    pub peers: Vec<SocketAddr>,
    pub nodes: Vec<MainlineDhtNode>,
    pub token: Option<Vec<u8>>,
    pub announced_port: Option<u16>,
    pub implied_port: bool,
}

#[inline]
fn push_bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut num_buf = [0u8; 20];
    let s = format_usize_ascii(bytes.len(), &mut num_buf);
    out.extend_from_slice(s);
    out.push(b':');
    out.extend_from_slice(bytes);
}

#[inline]
fn push_bencode_u64(out: &mut Vec<u8>, val: u64) {
    let mut num_buf = [0u8; 20];
    out.push(b'i');
    out.extend_from_slice(format_u64_ascii(val, &mut num_buf));
    out.push(b'e');
}

fn format_usize_ascii(val: usize, buf: &mut [u8; 20]) -> &[u8] {
    format_u64_ascii(val as u64, buf)
}

fn format_u64_ascii(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        buf[19] = b'0';
        return &buf[19..20];
    }
    let mut pos = 20usize;
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &buf[pos..20]
}

/// Encodes a BEP-5 `get_peers` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_get_peers(tx_id: &[u8], node_id: &[u8; 20], info_hash: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(104 + tx_id.len());
    out.push(b'd');
    // "a": {"id": <20B>, "info_hash": <20B>}
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"info_hash");
    push_bencode_bytes(&mut out, info_hash);
    out.push(b'e');
    // "q": "get_peers"
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"get_peers");
    // "t": <tx_id>
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    // "y": "q"
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `find_node` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_find_node(tx_id: &[u8], node_id: &[u8; 20], target: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(104 + tx_id.len());
    out.push(b'd');
    // "a": {"id": <20B>, "target": <20B>}
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"target");
    push_bencode_bytes(&mut out, target);
    out.push(b'e');
    // "q": "find_node"
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"find_node");
    // "t": <tx_id>
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    // "y": "q"
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `announce_peer` KRPC query with canonically sorted dictionary keys.
#[must_use]
pub fn encode_announce_peer(
    tx_id: &[u8],
    node_id: &[u8; 20],
    info_hash: &[u8; 20],
    port: u16,
    token: &[u8],
    implied_port: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(144 + tx_id.len() + token.len());
    out.push(b'd');
    // "a": {"id", "implied_port", "info_hash", "port", "token"} (sorted!)
    push_bencode_bytes(&mut out, b"a");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, node_id);
    push_bencode_bytes(&mut out, b"implied_port");
    push_bencode_u64(&mut out, u64::from(implied_port));
    push_bencode_bytes(&mut out, b"info_hash");
    push_bencode_bytes(&mut out, info_hash);
    push_bencode_bytes(&mut out, b"port");
    push_bencode_u64(&mut out, u64::from(port));
    push_bencode_bytes(&mut out, b"token");
    push_bencode_bytes(&mut out, token);
    out.push(b'e');
    // "q": "announce_peer"
    push_bencode_bytes(&mut out, b"q");
    push_bencode_bytes(&mut out, b"announce_peer");
    // "t": <tx_id>
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    // "y": "q"
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"q");
    out.push(b'e');
    out
}

/// Encodes a BEP-5 `get_peers` KRPC response carrying compact 6-byte IPv4 `values`, 26-byte `nodes`, and `token`.
#[must_use]
pub fn encode_get_peers_response(
    tx_id: &[u8],
    responder_id: &[u8; 20],
    peers: &[SocketAddrV4],
    nodes: &[MainlineDhtNode],
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + peers.len() * 8 + nodes.len() * 26 + token.len());
    out.push(b'd');
    // "r": {"id", "nodes", "token", "values"} (sorted!)
    push_bencode_bytes(&mut out, b"r");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, responder_id);
    if !nodes.is_empty() {
        let mut packed_nodes = Vec::with_capacity(nodes.len() * 26);
        for n in nodes {
            packed_nodes.extend_from_slice(&n.node_id);
            packed_nodes.extend_from_slice(&n.addr.ip().octets());
            packed_nodes.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes");
        push_bencode_bytes(&mut out, &packed_nodes);
    }
    if !token.is_empty() {
        push_bencode_bytes(&mut out, b"token");
        push_bencode_bytes(&mut out, token);
    }
    if !peers.is_empty() {
        push_bencode_bytes(&mut out, b"values");
        out.push(b'l');
        for peer in peers {
            let mut compact = [0u8; 6];
            compact[0..4].copy_from_slice(&peer.ip().octets());
            compact[4..6].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    out.push(b'e');
    // "t": <tx_id>
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    // "y": "r"
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"r");
    out.push(b'e');
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BencodeVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BencodeVal<'a>>),
    Dict(Vec<(&'a [u8], BencodeVal<'a>)>),
}

impl<'a> BencodeVal<'a> {
    fn get_bytes(&self, key: &[u8]) -> Option<&'a [u8]> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::Bytes(b) = v
            {
                Some(*b)
            } else {
                None
            }
        })
    }

    fn get_int(&self, key: &[u8]) -> Option<i64> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::Int(n) = v
            {
                Some(*n)
            } else {
                None
            }
        })
    }

    fn get_list(&self, key: &[u8]) -> Option<&[BencodeVal<'a>]> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key
                && let Self::List(items) = v
            {
                Some(items.as_slice())
            } else {
                None
            }
        })
    }

    fn get_dict(&self, key: &[u8]) -> Option<&BencodeVal<'a>> {
        let Self::Dict(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| {
            if *k == key && matches!(v, Self::Dict(_)) {
                Some(v)
            } else {
                None
            }
        })
    }
}

fn parse_bencode_bytes<'a>(input: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start = *pos;
    if start >= input.len() || !input[start].is_ascii_digit() {
        return None;
    }
    let mut len = 0usize;
    let mut digits = 0usize;
    while *pos < input.len() && input[*pos].is_ascii_digit() {
        let d = (input[*pos] - b'0') as usize;
        if digits == 1 && len == 0 {
            return None; // Reject leading zero (`05:...`)
        }
        len = len.checked_mul(10)?.checked_add(d)?;
        *pos += 1;
        digits += 1;
        if digits > 6 || len > MAX_KRPC_PACKET_BYTES {
            return None;
        }
    }
    if *pos >= input.len() || input[*pos] != b':' {
        return None;
    }
    *pos += 1;
    let end = pos.checked_add(len)?;
    let slice = input.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn parse_bencode_value<'a>(
    input: &'a [u8],
    pos: &mut usize,
    depth: usize,
    budget: &mut usize,
) -> Option<BencodeVal<'a>> {
    if depth > MAX_BENCODE_DEPTH || *budget == 0 || *pos >= input.len() {
        return None;
    }
    *budget -= 1;
    match input[*pos] {
        b'i' => {
            *pos += 1;
            let neg = if *pos < input.len() && input[*pos] == b'-' {
                *pos += 1;
                true
            } else {
                false
            };
            if *pos >= input.len() || !input[*pos].is_ascii_digit() {
                return None;
            }
            let first_digit = input[*pos];
            let mut acc = 0i64;
            let mut count = 0usize;
            while *pos < input.len() && input[*pos].is_ascii_digit() {
                let d = i64::from(input[*pos] - b'0');
                acc = if neg {
                    acc.checked_mul(10)?.checked_sub(d)?
                } else {
                    acc.checked_mul(10)?.checked_add(d)?
                };
                *pos += 1;
                count += 1;
                if count > 19 {
                    return None;
                }
            }
            if (neg && acc == 0) || (first_digit == b'0' && count > 1) {
                return None; // Reject `i-0e` and `i03e`
            }
            if *pos >= input.len() || input[*pos] != b'e' {
                return None;
            }
            *pos += 1;
            Some(BencodeVal::Int(acc))
        }
        b'l' => {
            *pos += 1;
            let mut items = Vec::new();
            while *pos < input.len() && input[*pos] != b'e' {
                items.push(parse_bencode_value(input, pos, depth + 1, budget)?);
            }
            if *pos >= input.len() || input[*pos] != b'e' {
                return None;
            }
            *pos += 1;
            Some(BencodeVal::List(items))
        }
        b'd' => {
            *pos += 1;
            let mut entries = Vec::new();
            while *pos < input.len() && input[*pos] != b'e' {
                if *budget == 0 {
                    return None;
                }
                *budget -= 1;
                let key = parse_bencode_bytes(input, pos)?;
                let val = parse_bencode_value(input, pos, depth + 1, budget)?;
                entries.push((key, val));
            }
            if *pos >= input.len() || input[*pos] != b'e' {
                return None;
            }
            *pos += 1;
            Some(BencodeVal::Dict(entries))
        }
        b'0'..=b'9' => parse_bencode_bytes(input, pos).map(BencodeVal::Bytes),
        _ => None,
    }
}

/// Safely parses a BEP-5 KRPC response or query packet (`<= 8 KiB`), extracting compact 6-byte
/// IPv4 (and 18-byte IPv6) `values`, 26-byte `nodes`, `token`, and query arguments.
#[must_use]
pub fn decode_krpc_peers_and_nodes(packet: &[u8]) -> Option<KrpcDecodedResponse> {
    if packet.is_empty() || packet.len() > MAX_KRPC_PACKET_BYTES {
        return None;
    }
    let mut pos = 0usize;
    let mut budget = MAX_BENCODE_ITEMS;
    let root = parse_bencode_value(packet, &mut pos, 0, &mut budget)?;
    if pos != packet.len() {
        return None;
    }

    let tx_id = root.get_bytes(b"t")?.to_vec();
    let msg_type = root.get_bytes(b"y")?;
    let mut out = KrpcDecodedResponse {
        tx_id,
        ..KrpcDecodedResponse::default()
    };

    match msg_type {
        b"r" => {
            let r_dict = root.get_dict(b"r")?;
            if let Some(id_slice) = r_dict.get_bytes(b"id")
                && let Ok(id) = id_slice.try_into()
            {
                out.responder_id = Some(id);
            }
            if let Some(tok) = r_dict.get_bytes(b"token") {
                out.token = Some(tok.to_vec());
            }
            if let Some(vals) = r_dict.get_list(b"values") {
                for item in vals {
                    let BencodeVal::Bytes(b) = item else {
                        continue;
                    };
                    if b.len() == 6 {
                        let port = u16::from_be_bytes([b[4], b[5]]);
                        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        if port != 0 && !ip.is_unspecified() && !ip.is_broadcast() {
                            let sa = SocketAddr::V4(SocketAddrV4::new(ip, port));
                            if !out.peers.contains(&sa) {
                                out.peers.push(sa);
                            }
                        }
                    } else if b.len() == 18 {
                        let ip_octets: [u8; 16] = b[0..16].try_into().ok()?;
                        let port = u16::from_be_bytes([b[16], b[17]]);
                        let ip = Ipv6Addr::from(ip_octets);
                        if port != 0 && !ip.is_unspecified() {
                            let sa = SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0));
                            if !out.peers.contains(&sa) {
                                out.peers.push(sa);
                            }
                        }
                    }
                }
            }
            if let Some(nodes_raw) = r_dict.get_bytes(b"nodes")
                && nodes_raw.len() % 26 == 0
            {
                for chunk in nodes_raw.as_chunks::<26>().0 {
                    let node_id: [u8; 20] = chunk[0..20].try_into().ok()?;
                    let ip = Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]);
                    let port = u16::from_be_bytes([chunk[24], chunk[25]]);
                    if port != 0 && !ip.is_unspecified() && !ip.is_broadcast() {
                        out.nodes.push(MainlineDhtNode {
                            node_id,
                            addr: SocketAddrV4::new(ip, port),
                        });
                    }
                }
            }
            Some(out)
        }
        b"q" => {
            let method = core::str::from_utf8(root.get_bytes(b"q")?).ok()?.to_owned();
            let a_dict = root.get_dict(b"a")?;
            if let Some(id_slice) = a_dict.get_bytes(b"id")
                && let Ok(id) = id_slice.try_into()
            {
                out.responder_id = Some(id);
            }
            if let Some(ih) = a_dict
                .get_bytes(b"info_hash")
                .or_else(|| a_dict.get_bytes(b"target"))
                && let Ok(arr) = ih.try_into()
            {
                out.target_or_info_hash = Some(arr);
            }
            if let Some(tok) = a_dict.get_bytes(b"token") {
                out.token = Some(tok.to_vec());
            }
            if let Some(port_val) = a_dict.get_int(b"port")
                && let Ok(p) = u16::try_from(port_val)
            {
                out.announced_port = Some(p);
            }
            out.implied_port = a_dict.get_int(b"implied_port") == Some(1);
            out.query_method = Some(method);
            Some(out)
        }
        _ => None,
    }
}

fn xor_dist_20(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Queries explicit BEP-5 DHT router socket addresses using non-blocking UDP `get_peers` walk
/// (and optional `announce_peer` when `announce_port` is `Some`), bounded strictly by `timeout`.
pub fn query_mainline_dht_endpoints(
    entry_routers: &[SocketAddr],
    local_node_id: &[u8; 20],
    info_hash: &[u8; 20],
    announce_port: Option<u16>,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    if entry_routers.is_empty() {
        return Ok(Vec::new());
    }
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_nonblocking(true)?;

    let mut frontier: Vec<([u8; 20], SocketAddr)> = entry_routers
        .iter()
        .filter(|sa| sa.is_ipv4())
        .map(|&sa| ([0xff; 20], sa))
        .collect();
    let mut queried: HashSet<SocketAddr> = HashSet::new();
    let mut pending_queries: BTreeMap<SocketAddr, [u8; 2]> = BTreeMap::new();
    let mut discovered_peers: Vec<SocketAddr> = Vec::new();
    let deadline = Instant::now() + timeout;
    let mut rx_buf = [0u8; 4_096];

    while Instant::now() < deadline {
        // Dispatch up to 4 concurrent unqueried closest contacts per wave:
        frontier.sort_by_key(|(dist, _)| *dist);
        let mut sent_this_wave = 0usize;
        for &(_, target_addr) in &frontier {
            if sent_this_wave >= 4 || queried.len() >= 32 {
                break;
            }
            if !queried.insert(target_addr) {
                continue;
            }
            let mut tx_id = [0u8; 2];
            os_random_fill(&mut tx_id);
            pending_queries.insert(target_addr, tx_id);
            let pkt = encode_get_peers(&tx_id, local_node_id, info_hash);
            let _ = socket.send_to(&pkt, target_addr);
            sent_this_wave += 1;
        }

        // Non-blocking drain of arrived KRPC replies:
        loop {
            match socket.recv_from(&mut rx_buf) {
                Ok((len, responder_src)) => {
                    let Some(expected_tx) = pending_queries.get(&responder_src).copied() else {
                        continue;
                    };
                    let Some(resp) = decode_krpc_peers_and_nodes(&rx_buf[..len]) else {
                        continue;
                    };
                    if resp.query_method.is_some()
                        || resp.tx_id.len() != 2
                        || !ct_eq_slice(&resp.tx_id, &expected_tx)
                    {
                        continue;
                    }
                    pending_queries.remove(&responder_src);
                    for p in resp.peers {
                        if !discovered_peers.contains(&p) {
                            discovered_peers.push(p);
                        }
                    }
                    if let (Some(port), Some(token)) = (announce_port, resp.token.as_deref()) {
                        let mut ann_tx = [0u8; 2];
                        os_random_fill(&mut ann_tx);
                        let ann_pkt = encode_announce_peer(
                            &ann_tx,
                            local_node_id,
                            info_hash,
                            port,
                            token,
                            false,
                        );
                        let _ = socket.send_to(&ann_pkt, responder_src);
                    }
                    for n in resp.nodes {
                        let sa = SocketAddr::V4(n.addr);
                        if !queried.contains(&sa) && !frontier.iter().any(|(_, a)| *a == sa) {
                            frontier.push((xor_dist_20(&n.node_id, info_hash), sa));
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(_) => break,
            }
        }

        if !discovered_peers.is_empty() && sent_this_wave == 0 {
            break;
        }
        let all_exhausted = frontier.iter().all(|(_, a)| queried.contains(a));
        if all_exhausted && !discovered_peers.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    Ok(discovered_peers)
}

/// Optional live bootstrap helper resolving [`PUBLIC_MAINLINE_DHT_ROUTERS`] and querying the
/// global Mainline DHT for `(chain_id, run)` at `unix_timestamp_secs`.
///
/// Never called during offline unit tests unless explicitly invoked by the caller.
pub fn discover_via_public_mainline_dht(
    chain_id: &str,
    run: u32,
    unix_timestamp_secs: u64,
    announce_port: Option<u16>,
    per_topic_timeout: Duration,
) -> Vec<SocketAddr> {
    let mut routers = Vec::new();
    for host in PUBLIC_MAINLINE_DHT_ROUTERS {
        if let Ok(addrs) = host.to_socket_addrs() {
            for a in addrs.filter(SocketAddr::is_ipv4) {
                if !routers.contains(&a) {
                    routers.push(a);
                }
            }
        }
    }
    if routers.is_empty() {
        return Vec::new();
    }
    let mut rand_seed = [0u8; 20];
    os_random_fill(&mut rand_seed);
    let mut discovered = Vec::new();
    for info_hash in active_rendezvous_info_hashes(chain_id, run, unix_timestamp_secs) {
        if let Ok(peers) = query_mainline_dht_endpoints(
            &routers,
            &rand_seed,
            &info_hash,
            announce_port,
            per_topic_timeout,
        ) {
            for p in peers {
                if !discovered.contains(&p) {
                    discovered.push(p);
                }
            }
        }
    }
    discovered
}

// =============================================================================================
// 3. Multicast LAN mDNS / Local Rendezvous (`239.255.88.67:9509`)
// =============================================================================================

fn compute_lan_chain_tag(chain_id: &str, run: u32) -> [u8; 16] {
    let h = domain_hash(
        "XCR.SERVERLESS.LAN_BEACON_TAG.V1",
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    );
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&h.0[..16]);
    tag
}

fn compute_lan_mac(chain_id: &str, run: u32, header_and_body: &[u8]) -> [u8; 8] {
    let h = domain_hash(
        "XCR.SERVERLESS.LAN_BEACON_MAC.V1",
        &[chain_id.as_bytes(), &run.to_le_bytes(), header_and_body],
    );
    let mut mac = [0u8; 8];
    mac.copy_from_slice(&h.0[..8]);
    mac
}

/// Authenticated 102-byte local LAN discovery frame bound strictly to `(chain_id, run)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanRendezvousFrame {
    pub node_address: Address,
    pub static_x25519: [u8; 32],
    pub p2p_port: u16,
    pub nonce: u64,
}

impl LanRendezvousFrame {
    #[must_use]
    pub fn encode(&self, chain_id: &str, run: u32) -> [u8; LAN_FRAME_LEN] {
        let mut buf = [0u8; LAN_FRAME_LEN];
        buf[0..4].copy_from_slice(&LAN_RENDEZVOUS_MAGIC);
        buf[4..20].copy_from_slice(&compute_lan_chain_tag(chain_id, run));
        buf[20..52].copy_from_slice(self.node_address.as_bytes());
        buf[52..84].copy_from_slice(&self.static_x25519);
        buf[84..86].copy_from_slice(&self.p2p_port.to_le_bytes());
        buf[86..94].copy_from_slice(&self.nonce.to_le_bytes());
        let mac = compute_lan_mac(chain_id, run, &buf[..94]);
        buf[94..102].copy_from_slice(&mac);
        buf
    }

    #[must_use]
    pub fn decode(bytes: &[u8], expected_chain_id: &str, expected_run: u32) -> Option<Self> {
        if bytes.len() != LAN_FRAME_LEN || bytes[0..4] != LAN_RENDEZVOUS_MAGIC {
            return None;
        }
        let expected_tag = compute_lan_chain_tag(expected_chain_id, expected_run);
        if !ct_eq_slice(&bytes[4..20], &expected_tag) {
            return None;
        }
        let expected_mac = compute_lan_mac(expected_chain_id, expected_run, &bytes[..94]);
        if !ct_eq_slice(&bytes[94..102], &expected_mac) {
            return None;
        }
        let p2p_port = u16::from_le_bytes(bytes[84..86].try_into().ok()?);
        if p2p_port == 0 {
            return None;
        }
        Some(Self {
            node_address: Address::from_bytes(bytes[20..52].try_into().ok()?),
            static_x25519: bytes[52..84].try_into().ok()?,
            p2p_port,
            nonce: u64::from_le_bytes(bytes[86..94].try_into().ok()?),
        })
    }
}

/// Non-blocking Wi-Fi / Ethernet LAN rendezvous helper (`239.255.88.67:9509`) enabling automatic
/// peer discovery with zero internet connectivity and zero bootstrap servers.
pub struct LanRendezvousBeacon {
    socket: UdpSocket,
    target_addr: SocketAddr,
    chain_id: String,
    run: u32,
    local_address: Address,
    static_x25519: [u8; 32],
    p2p_port: u16,
}

impl LanRendezvousBeacon {
    /// Binds to the standard LAN multicast group `239.255.88.67:9509` (falling back to an
    /// ephemeral local port for outbound beacons if another local daemon already holds `9509`).
    pub fn bind_multicast(
        chain_id: &str,
        run: u32,
        local_address: Address,
        static_x25519: [u8; 32],
        p2p_port: u16,
    ) -> io::Result<Self> {
        let preferred = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            LAN_RENDEZVOUS_PORT,
        ));
        let socket = UdpSocket::bind(preferred).or_else(|_| {
            UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        })?;
        socket.set_nonblocking(true)?;
        let _ = socket.set_multicast_loop_v4(true);
        let _ = socket.set_multicast_ttl_v4(1);
        let _ = socket.join_multicast_v4(&LAN_RENDEZVOUS_MULTICAST_IPV4, &Ipv4Addr::UNSPECIFIED);

        Ok(Self {
            socket,
            target_addr: SocketAddr::V4(SocketAddrV4::new(
                LAN_RENDEZVOUS_MULTICAST_IPV4,
                LAN_RENDEZVOUS_PORT,
            )),
            chain_id: chain_id.to_owned(),
            run,
            local_address,
            static_x25519,
            p2p_port,
        })
    }

    /// Binds to explicit `(bind_addr, target_addr)` endpoints (useful for deterministic local
    /// loopback tests or custom subnet broadcast targets).
    pub fn bind_custom(
        bind_addr: SocketAddr,
        target_addr: SocketAddr,
        chain_id: &str,
        run: u32,
        local_address: Address,
        static_x25519: [u8; 32],
        p2p_port: u16,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            target_addr,
            chain_id: chain_id.to_owned(),
            run,
            local_address,
            static_x25519,
            p2p_port,
        })
    }

    #[inline]
    pub fn local_beacon_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    #[inline]
    pub fn set_target_addr(&mut self, target_addr: SocketAddr) {
        self.target_addr = target_addr;
    }

    /// Transmits a single non-blocking `LanRendezvousFrame` to the configured multicast/LAN target.
    pub fn send_beacon(&self) -> io::Result<()> {
        let mut n = [0u8; 8];
        os_random_fill(&mut n);
        let frame = LanRendezvousFrame {
            node_address: self.local_address,
            static_x25519: self.static_x25519,
            p2p_port: self.p2p_port,
            nonce: u64::from_le_bytes(n),
        };
        let wire = frame.encode(&self.chain_id, self.run);
        match self.socket.send_to(&wire, self.target_addr) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Drains all queued LAN rendezvous frames without blocking, filtering out self-echoes and
    /// beacons from foreign `(chain_id, run)` networks.
    pub fn poll_discovered_peers(&self) -> Vec<PeerDescriptor> {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            match self.socket.recv_from(&mut buf) {
                Ok((len, src)) => {
                    let Some(frame) =
                        LanRendezvousFrame::decode(&buf[..len], &self.chain_id, self.run)
                    else {
                        continue;
                    };
                    if frame.node_address == self.local_address {
                        continue; // Ignore own multicast loopback echo
                    }
                    let peer_sock = SocketAddr::new(src.ip(), frame.p2p_port);
                    let desc = PeerDescriptor {
                        address: frame.node_address,
                        static_x25519: frame.static_x25519,
                        socket_addr: peer_sock,
                    };
                    if !out
                        .iter()
                        .any(|d: &PeerDescriptor| d.address == desc.address)
                    {
                        out.push(desc);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
        out
    }
}

// =============================================================================================
// 4. 2-Packet UDP Hole-Punching Coordinator (`HolePunchPlan` / `HolePunchRelay`)
// =============================================================================================

/// Coordinated 2-packet UDP hole-punch instruction sent by a common public introducer to each
/// home-NAT peer:
/// - **Packet #1** opens the outbound/inbound NAT state-table mapping on the local home router.
/// - **Packet #2** traverses the remote router's freshly opened pinhole to complete direct P2P!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolePunchPlan {
    pub session_nonce: u64,
    pub target_peer: Address,
    pub target_static_x25519: [u8; 32],
    pub target_external_addr: SocketAddr,
    pub probe_packets: u8,
    pub retry_spacing_ms: u16,
}

#[inline]
fn is_valid_hole_punch_target(addr: &SocketAddr) -> bool {
    addr.port() != 0
        && (crate::dht::is_public_ip(&addr.ip()) || (cfg!(test) && addr.ip().is_loopback()))
}

impl HolePunchPlan {
    pub const DEFAULT_PROBE_PACKETS: u8 = 2;
    pub const MAX_PROBE_PACKETS: u8 = 8;
    pub const DEFAULT_RETRY_SPACING_MS: u16 = 25;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(98);
        out.extend_from_slice(&HOLE_PUNCH_PLAN_MAGIC);
        out.extend_from_slice(&self.session_nonce.to_le_bytes());
        out.extend_from_slice(self.target_peer.as_bytes());
        out.extend_from_slice(&self.target_static_x25519);
        crate::dht::encode_socket_addr(&self.target_external_addr, &mut out);
        out.push(self.probe_packets);
        out.extend_from_slice(&self.retry_spacing_ms.to_le_bytes());
        out
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 86 || bytes[0..4] != HOLE_PUNCH_PLAN_MAGIC {
            return None;
        }
        let session_nonce = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
        let target_peer = Address::from_bytes(bytes[12..44].try_into().ok()?);
        let target_static_x25519: [u8; 32] = bytes[44..76].try_into().ok()?;
        let mut pos = 76usize;
        let target_external_addr = crate::dht::decode_socket_addr(bytes, &mut pos)?;
        if !is_valid_hole_punch_target(&target_external_addr) {
            return None;
        }
        if pos + 3 != bytes.len() {
            return None;
        }
        let probe_packets = bytes[pos];
        if probe_packets == 0 || probe_packets > Self::MAX_PROBE_PACKETS {
            return None;
        }
        let retry_spacing_ms = u16::from_le_bytes(bytes[pos + 1..pos + 3].try_into().ok()?);
        Some(Self {
            session_nonce,
            target_peer,
            target_static_x25519,
            target_external_addr,
            probe_packets,
            retry_spacing_ms,
        })
    }

    /// Builds an authenticated 53-byte hole-punch probe payload (`seq in 0..probe_packets`).
    #[must_use]
    pub fn encode_probe_payload(&self, sender_address: &Address, seq: u8) -> [u8; 53] {
        let mut buf = [0u8; 53];
        buf[0..4].copy_from_slice(&HOLE_PUNCH_PROBE_MAGIC);
        buf[4..12].copy_from_slice(&self.session_nonce.to_le_bytes());
        buf[12..44].copy_from_slice(sender_address.as_bytes());
        buf[44] = seq;
        let tag = domain_hash(
            "XCR.SERVERLESS.HOLE_PUNCH_PROBE.V1",
            &[&buf[..45], self.target_peer.as_bytes()],
        );
        buf[45..53].copy_from_slice(&tag.0[..8]);
        buf
    }

    /// Verifies an incoming hole-punch probe payload intended for `local_address`, returning
    /// `(remote_sender_address, probe_seq)` if valid.
    #[must_use]
    pub fn verify_probe_payload(
        payload: &[u8],
        local_address: &Address,
        expected_session_nonce: Option<u64>,
    ) -> Option<(Address, u64, u8)> {
        if payload.len() != 53 || payload[0..4] != HOLE_PUNCH_PROBE_MAGIC {
            return None;
        }
        let nonce = u64::from_le_bytes(payload[4..12].try_into().ok()?);
        if let Some(exp) = expected_session_nonce
            && nonce != exp
        {
            return None;
        }
        let sender = Address::from_bytes(payload[12..44].try_into().ok()?);
        let seq = payload[44];
        let expected_tag = domain_hash(
            "XCR.SERVERLESS.HOLE_PUNCH_PROBE.V1",
            &[&payload[..45], local_address.as_bytes()],
        );
        if !ct_eq_slice(&payload[45..53], &expected_tag.0[..8]) {
            return None;
        }
        Some((sender, nonce, seq))
    }

    /// Executes the UDP punch burst (`2..=8` packets) over `endpoint` (`ChannelTag::P2pHandshake`).
    pub fn execute_punch(
        &self,
        endpoint: &mut UdpQuicEndpoint,
        local_address: &Address,
    ) -> io::Result<usize> {
        if !is_valid_hole_punch_target(&self.target_external_addr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hole-punch target must be a routable public IP address",
            ));
        }
        let count = self.probe_packets.clamp(2, Self::MAX_PROBE_PACKETS);
        let mut sent = 0usize;
        for seq in 0..count {
            let probe = self.encode_probe_payload(local_address, seq);
            endpoint.send_1rtt_raw(self.target_external_addr, ChannelTag::P2pHandshake, &probe)?;
            sent += 1;
        }
        Ok(sent)
    }
}

#[derive(Clone, Copy, Debug)]
struct RegisteredNatPeer {
    descriptor: PeerDescriptor,
    topology: NatTopology,
    order: u64,
}

impl RegisteredNatPeer {
    fn punchable_external_addr(&self) -> Option<SocketAddr> {
        let addr = match self.topology {
            NatTopology::PublicDirect(addr) => Some(addr),
            NatTopology::EndpointIndependentCone {
                external_mapped, ..
            } => Some(external_mapped),
            NatTopology::Unknown | NatTopology::SymmetricNatRelayRequired { .. } => None,
        }?;
        is_valid_hole_punch_target(&addr).then_some(addr)
    }
}

/// Maximum peers tracked concurrently by [`HolePunchRelay`].
pub const MAX_HOLE_PUNCH_RELAY_PEERS: usize = 4_096;

/// Rendezvous coordinator hosted implicitly by any public peer to introduce two home-NAT peers
/// whose [`NatDetector`] classifications support direct UDP hole-punching (`EndpointIndependentCone`
/// or `PublicDirect`).
pub struct HolePunchRelay {
    peers: BTreeMap<[u8; 32], RegisteredNatPeer>,
    relay_salt: [u8; 32],
    next_counter: u64,
    next_order: u64,
}

impl Default for HolePunchRelay {
    fn default() -> Self {
        Self::new()
    }
}

impl HolePunchRelay {
    pub const MAX_PEERS: usize = MAX_HOLE_PUNCH_RELAY_PEERS;

    #[must_use]
    pub fn new() -> Self {
        let mut relay_salt = [0u8; 32];
        os_random_fill(&mut relay_salt);
        Self {
            peers: BTreeMap::new(),
            relay_salt,
            next_counter: 1,
            next_order: 1,
        }
    }

    #[inline]
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Registers or updates a connected peer's descriptor and classified [`NatTopology`].
    pub fn register_peer(&mut self, descriptor: PeerDescriptor, topology: NatTopology) {
        if !self.peers.contains_key(&descriptor.address.0) && self.peers.len() >= Self::MAX_PEERS {
            let evict_key = self
                .peers
                .iter()
                .filter(|(_, entry)| entry.punchable_external_addr().is_none())
                .min_by_key(|(_, entry)| entry.order)
                .or_else(|| self.peers.iter().min_by_key(|(_, entry)| entry.order))
                .map(|(k, _)| *k);
            if let Some(k) = evict_key {
                self.peers.remove(&k);
            }
        }
        let order = self.next_order;
        self.next_order = self.next_order.wrapping_add(1);
        self.peers.insert(
            descriptor.address.0,
            RegisteredNatPeer {
                descriptor,
                topology,
                order,
            },
        );
    }

    /// Registers a peer directly from its [`NatDetector`] reflection history.
    pub fn register_from_detector(&mut self, descriptor: PeerDescriptor, detector: &NatDetector) {
        self.register_peer(descriptor, detector.classify());
    }

    /// Produces simultaneous `(plan_for_a, plan_for_b)` 2-packet UDP hole-punch instructions when
    /// both `peer_a` and `peer_b` have consistent endpoint-independent external mappings.
    ///
    /// Returns `None` if either peer is unknown or behind an unpunchable `SymmetricNatRelayRequired`.
    pub fn coordinate_pair(
        &mut self,
        peer_a: &Address,
        peer_b: &Address,
    ) -> Option<(HolePunchPlan, HolePunchPlan)> {
        if peer_a == peer_b {
            return None;
        }
        let entry_a = *self.peers.get(&peer_a.0)?;
        let entry_b = *self.peers.get(&peer_b.0)?;
        let ext_a = entry_a.punchable_external_addr()?;
        let ext_b = entry_b.punchable_external_addr()?;

        let ctr = self.next_counter;
        self.next_counter = self.next_counter.wrapping_add(1);
        let nonce_hash = domain_hash(
            "XCR.SERVERLESS.HOLE_PUNCH_NONCE.V1",
            &[
                &self.relay_salt,
                &ctr.to_le_bytes(),
                peer_a.as_bytes(),
                peer_b.as_bytes(),
            ],
        );
        let session_nonce = u64::from_le_bytes(nonce_hash.0[..8].try_into().ok()?);

        let plan_for_a = HolePunchPlan {
            session_nonce,
            target_peer: entry_b.descriptor.address,
            target_static_x25519: entry_b.descriptor.static_x25519,
            target_external_addr: ext_b,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        let plan_for_b = HolePunchPlan {
            session_nonce,
            target_peer: entry_a.descriptor.address,
            target_static_x25519: entry_a.descriptor.static_x25519,
            target_external_addr: ext_a,
            probe_packets: HolePunchPlan::DEFAULT_PROBE_PACKETS,
            retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
        };
        Some((plan_for_a, plan_for_b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_daily_rendezvous_info_hash_rotates_and_isolates_chains() {
        let day_100 = rendezvous_info_hash("credits-mainnet", 1, 100);
        let day_100_again = rendezvous_info_hash("credits-mainnet", 1, 100);
        let day_101 = rendezvous_info_hash("credits-mainnet", 1, 101);
        let other_run = rendezvous_info_hash("credits-mainnet", 2, 100);
        let other_chain = rendezvous_info_hash("credits-testnet", 1, 100);

        assert_eq!(day_100, day_100_again);
        assert_ne!(day_100, day_101);
        assert_ne!(day_100, other_run);
        assert_ne!(day_100, other_chain);

        let pair =
            active_rendezvous_info_hashes("credits-mainnet", 1, 101 * SECONDS_PER_UTC_DAY + 5);
        assert_eq!(pair, [day_101, day_100]);
    }

    #[test]
    fn bep5_krpc_bencode_roundtrips_compact_peer_extraction_and_mock_router_walk() {
        let tx_id = b"x1";
        let local_id = [0x42u8; 20];
        let info_hash = rendezvous_info_hash("credits-mainnet", 1, 20_500);

        // 1. Query round-trips (`get_peers`, `find_node`, `announce_peer`):
        let gp = encode_get_peers(tx_id, &local_id, &info_hash);
        let gp_dec = decode_krpc_peers_and_nodes(&gp).expect("decode get_peers");
        assert_eq!(gp_dec.tx_id, tx_id);
        assert_eq!(gp_dec.query_method.as_deref(), Some("get_peers"));
        assert_eq!(gp_dec.responder_id, Some(local_id));
        assert_eq!(gp_dec.target_or_info_hash, Some(info_hash));

        let fn_pkt = encode_find_node(b"f9", &local_id, &[0x99; 20]);
        let fn_dec = decode_krpc_peers_and_nodes(&fn_pkt).expect("decode find_node");
        assert_eq!(fn_dec.query_method.as_deref(), Some("find_node"));
        assert_eq!(fn_dec.target_or_info_hash, Some([0x99; 20]));

        let ann = encode_announce_peer(b"a7", &local_id, &info_hash, 9501, b"tok-xyz", true);
        let ann_dec = decode_krpc_peers_and_nodes(&ann).expect("decode announce_peer");
        assert_eq!(ann_dec.query_method.as_deref(), Some("announce_peer"));
        assert_eq!(ann_dec.announced_port, Some(9501));
        assert!(ann_dec.implied_port);
        assert_eq!(ann_dec.token.as_deref(), Some(&b"tok-xyz"[..]));

        // 2. Response round-trip with compact 6-byte `values` and 26-byte `nodes`:
        let peer1: SocketAddrV4 = "203.0.113.15:9501".parse().unwrap();
        let peer2: SocketAddrV4 = "198.51.100.88:9502".parse().unwrap();
        let node1 = MainlineDhtNode {
            node_id: [0x11; 20],
            addr: "192.0.2.44:6881".parse().unwrap(),
        };
        let resp_bytes =
            encode_get_peers_response(tx_id, &[0x77; 20], &[peer1, peer2], &[node1], b"write-tok");
        let resp_dec = decode_krpc_peers_and_nodes(&resp_bytes).expect("decode KRPC response");
        assert_eq!(resp_dec.tx_id, tx_id);
        assert_eq!(resp_dec.responder_id, Some([0x77; 20]));
        assert_eq!(
            resp_dec.peers,
            vec![SocketAddr::V4(peer1), SocketAddr::V4(peer2)]
        );
        assert_eq!(resp_dec.nodes, vec![node1]);
        assert_eq!(resp_dec.token.as_deref(), Some(&b"write-tok"[..]));

        // Malformed / deeply nested bencode is safely rejected without panic:
        assert!(decode_krpc_peers_and_nodes(b"").is_none());
        assert!(decode_krpc_peers_and_nodes(b"d1:ti-0ee").is_none());
        assert!(decode_krpc_peers_and_nodes(b"d1:t02:abe").is_none());
        let deep_lists = vec![b'l'; 40];
        assert!(decode_krpc_peers_and_nodes(&deep_lists).is_none());

        // 3. Offline loopback 2-hop BEP-5 DHT walk (`router -> closer node -> target Credits peer`):
        let router_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let router_addr = router_sock.local_addr().unwrap();
        let SocketAddr::V4(closer_v4) = closer_sock.local_addr().unwrap() else {
            unreachable!()
        };
        let advertised_xcr_peer: SocketAddrV4 = "203.0.113.200:9501".parse().unwrap();

        let server_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 1_500];
            // Hop 1: `router_sock` receives `get_peers` and returns `closer_v4` in `nodes`:
            let (n1, src1) = router_sock.recv_from(&mut buf).unwrap();
            let q1 = decode_krpc_peers_and_nodes(&buf[..n1]).unwrap();
            let reply1 = encode_get_peers_response(
                &q1.tx_id,
                &[0x10; 20],
                &[],
                &[MainlineDhtNode {
                    node_id: info_hash,
                    addr: closer_v4,
                }],
                b"",
            );
            router_sock.send_to(&reply1, src1).unwrap();

            // Hop 2: `closer_sock` receives `get_peers` and returns `advertised_xcr_peer` + `token`:
            let (n2, src2) = closer_sock.recv_from(&mut buf).unwrap();
            let q2 = decode_krpc_peers_and_nodes(&buf[..n2]).unwrap();
            let reply2 = encode_get_peers_response(
                &q2.tx_id,
                &info_hash,
                &[advertised_xcr_peer],
                &[],
                b"tok42",
            );
            closer_sock.send_to(&reply2, src2).unwrap();

            // Also verify client automatically sent `announce_peer` with `tok42`:
            closer_sock
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let (n3, _) = closer_sock.recv_from(&mut buf).unwrap();
            let q3 = decode_krpc_peers_and_nodes(&buf[..n3]).unwrap();
            assert_eq!(q3.query_method.as_deref(), Some("announce_peer"));
            assert_eq!(q3.announced_port, Some(9505));
            assert_eq!(q3.token.as_deref(), Some(&b"tok42"[..]));
        });

        let found = query_mainline_dht_endpoints(
            &[router_addr],
            &local_id,
            &info_hash,
            Some(9505),
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(found, vec![SocketAddr::V4(advertised_xcr_peer)]);
        server_thread.join().unwrap();
    }

    #[test]
    fn lan_rendezvous_beacon_discovers_peers_and_isolates_chain_id_and_self_echoes() {
        let addr_laptop_a = Address::from_bytes([0xa1; 32]);
        let addr_laptop_b = Address::from_bytes([0xb2; 32]);
        let addr_foreign = Address::from_bytes([0xc3; 32]);

        let mut laptop_b = LanRendezvousBeacon::bind_custom(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:9".parse().unwrap(),
            "credits-lan",
            7,
            addr_laptop_b,
            [0x22; 32],
            9502,
        )
        .unwrap();
        let target = laptop_b.local_beacon_addr().unwrap();
        laptop_b.set_target_addr(target);

        let laptop_a = LanRendezvousBeacon::bind_custom(
            "127.0.0.1:0".parse().unwrap(),
            target,
            "credits-lan",
            7,
            addr_laptop_a,
            [0x11; 32],
            9501,
        )
        .unwrap();
        let wrong_chain = LanRendezvousBeacon::bind_custom(
            "127.0.0.1:0".parse().unwrap(),
            target,
            "other-chain",
            7,
            addr_foreign,
            [0x33; 32],
            9503,
        )
        .unwrap();
        let wrong_run = LanRendezvousBeacon::bind_custom(
            "127.0.0.1:0".parse().unwrap(),
            target,
            "credits-lan",
            8,
            addr_foreign,
            [0x33; 32],
            9504,
        )
        .unwrap();

        // Send self-echo (`laptop_b`), wrong chain, wrong run, and genuine `laptop_a` beacon:
        laptop_b.send_beacon().unwrap();
        wrong_chain.send_beacon().unwrap();
        wrong_run.send_beacon().unwrap();
        laptop_a.send_beacon().unwrap();

        let deadline = Instant::now() + Duration::from_millis(250);
        let mut peers = Vec::new();
        while Instant::now() < deadline && peers.is_empty() {
            peers = laptop_b.poll_discovered_peers();
            if peers.is_empty() {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].address, addr_laptop_a);
        assert_eq!(peers[0].static_x25519, [0x11; 32]);
        assert_eq!(
            peers[0].socket_addr,
            SocketAddr::from(([127, 0, 0, 1], 9501))
        );
    }

    #[test]
    fn two_packet_udp_hole_punch_coordinator_connects_cone_nat_peers_and_refuses_symmetric() {
        let timeout = Duration::from_millis(250);
        let mut ep_home_a = UdpQuicEndpoint::bind_loopback(0x1111, timeout).unwrap();
        let mut ep_home_b = UdpQuicEndpoint::bind_loopback(0x2222, timeout).unwrap();

        let peer_a = PeerDescriptor {
            address: Address::from_bytes([0x0a; 32]),
            static_x25519: [0xaa; 32],
            socket_addr: "192.168.1.10:9400".parse().unwrap(),
        };
        let peer_b = PeerDescriptor {
            address: Address::from_bytes([0x0b; 32]),
            static_x25519: [0xbb; 32],
            socket_addr: "10.0.0.20:9400".parse().unwrap(),
        };
        let peer_sym = PeerDescriptor {
            address: Address::from_bytes([0x0c; 32]),
            static_x25519: [0xcc; 32],
            socket_addr: "10.0.0.30:9400".parse().unwrap(),
        };

        // Classify home routers via `NatDetector` STUN-style observations from two public peers:
        let r1: SocketAddr = "198.51.100.1:9501".parse().unwrap();
        let r2: SocketAddr = "198.51.100.2:9501".parse().unwrap();

        let mut det_a = NatDetector::new(peer_a.socket_addr);
        det_a.record_observation(r1, ep_home_a.local_addr());
        det_a.record_observation(r2, ep_home_a.local_addr());

        let mut det_b = NatDetector::new(peer_b.socket_addr);
        det_b.record_observation(r1, ep_home_b.local_addr());
        det_b.record_observation(r2, ep_home_b.local_addr());

        let mut det_sym = NatDetector::new(peer_sym.socket_addr);
        det_sym.record_observation(r1, "203.0.113.55:40001".parse().unwrap());
        det_sym.record_observation(r2, "203.0.113.55:40999".parse().unwrap());

        let mut relay = HolePunchRelay::new();
        relay.register_from_detector(peer_a, &det_a);
        relay.register_from_detector(peer_b, &det_b);
        relay.register_from_detector(peer_sym, &det_sym);

        // Symmetric NAT cannot be direct-punched -> coordinator returns `None` so EdgeRelay is used:
        assert!(
            relay
                .coordinate_pair(&peer_a.address, &peer_sym.address)
                .is_none()
        );

        // Two Endpoint-Independent Cone NAT peers get matching 2-packet punch plans:
        let (plan_a, plan_b) = relay
            .coordinate_pair(&peer_a.address, &peer_b.address)
            .expect("coordinate cone NAT pair");
        assert_eq!(plan_a.session_nonce, plan_b.session_nonce);
        assert_eq!(plan_a.probe_packets, 2);
        assert_eq!(plan_a.target_external_addr, ep_home_b.local_addr());
        assert_eq!(plan_b.target_external_addr, ep_home_a.local_addr());

        // Wire round-trip of `HolePunchPlan`:
        let decoded_a = HolePunchPlan::decode(&plan_a.encode()).unwrap();
        assert_eq!(decoded_a, plan_a);

        // Both peers execute their 2-packet UDP punch simultaneously and authenticate each other's probes!
        assert_eq!(
            decoded_a
                .execute_punch(&mut ep_home_a, &peer_a.address)
                .unwrap(),
            2
        );
        assert_eq!(
            plan_b
                .execute_punch(&mut ep_home_b, &peer_b.address)
                .unwrap(),
            2
        );

        for expected_seq in 0..2u8 {
            let (src_on_b, pkt_on_b) = ep_home_b.recv_packet().unwrap();
            assert_eq!(src_on_b, ep_home_a.local_addr());
            let (sender_a, nonce_a, seq_a) = HolePunchPlan::verify_probe_payload(
                &pkt_on_b.frame.unwrap().payload,
                &peer_b.address,
                Some(plan_b.session_nonce),
            )
            .expect("authentic hole-punch probe from A");
            assert_eq!(sender_a, peer_a.address);
            assert_eq!(nonce_a, plan_b.session_nonce);
            assert_eq!(seq_a, expected_seq);
        }
    }

    #[test]
    fn hole_punch_bounds_target_validation_relay_cap_and_krpc_tx_id_verification() {
        // 1. `HolePunchPlan` enforces `1 <= probe_packets <= 8` and public IP targets.
        let base_plan = HolePunchPlan {
            session_nonce: 0x1234_5678,
            target_peer: Address::from_bytes([0x44; 32]),
            target_static_x25519: [0x55; 32],
            target_external_addr: "8.8.8.8:9501".parse().unwrap(),
            probe_packets: 8,
            retry_spacing_ms: 25,
        };
        assert_eq!(HolePunchPlan::decode(&base_plan.encode()), Some(base_plan));

        let mut too_many_probes = base_plan;
        too_many_probes.probe_packets = 9;
        assert!(HolePunchPlan::decode(&too_many_probes.encode()).is_none());

        let mut zero_probes = base_plan;
        zero_probes.probe_packets = 0;
        assert!(HolePunchPlan::decode(&zero_probes.encode()).is_none());

        // `execute_punch` also clamps in-memory `probe_packets` at `<= 8` and rejects non-public targets:
        let mut ep = UdpQuicEndpoint::bind_loopback(0x7001, Duration::from_millis(50)).unwrap();
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut burst_plan = base_plan;
        burst_plan.target_external_addr = sink.local_addr().unwrap();
        burst_plan.probe_packets = 200;
        assert_eq!(
            burst_plan
                .execute_punch(&mut ep, &Address::from_bytes([0x11; 32]))
                .unwrap(),
            8
        );

        for bad_target in [
            "10.0.0.1:9501",
            "192.168.1.5:9501",
            "100.64.0.1:9501",
            "203.0.113.5:9501",
            "224.0.0.1:9501",
            "[2001:db8::1]:9501",
            "[::ffff:10.0.0.1]:9501",
            "8.8.8.8:0",
        ] {
            let mut bad_plan = base_plan;
            bad_plan.target_external_addr = bad_target.parse().unwrap();
            assert!(
                HolePunchPlan::decode(&bad_plan.encode()).is_none(),
                "must reject {bad_target}"
            );
            assert!(
                bad_plan
                    .execute_punch(&mut ep, &Address::from_bytes([0x11; 32]))
                    .is_err(),
                "execute_punch must reject {bad_target}"
            );
        }

        // 2. `HolePunchRelay` caps `peers <= 4_096` and refuses non-public external mappings.
        let mut relay = HolePunchRelay::new();
        let bad_peer_a = PeerDescriptor {
            address: Address::from_bytes([0xf1; 32]),
            static_x25519: [1; 32],
            socket_addr: "192.168.1.2:9400".parse().unwrap(),
        };
        let bad_peer_b = PeerDescriptor {
            address: Address::from_bytes([0xf2; 32]),
            static_x25519: [2; 32],
            socket_addr: "192.168.1.3:9400".parse().unwrap(),
        };
        relay.register_peer(
            bad_peer_a,
            NatTopology::PublicDirect("100.64.0.10:9501".parse().unwrap()),
        );
        relay.register_peer(
            bad_peer_b,
            NatTopology::PublicDirect("8.8.8.8:9501".parse().unwrap()),
        );
        assert!(
            relay
                .coordinate_pair(&bad_peer_a.address, &bad_peer_b.address)
                .is_none()
        );

        for i in 0..(HolePunchRelay::MAX_PEERS + 128) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let desc = PeerDescriptor {
                address: Address::from_bytes(id),
                static_x25519: [0x33; 32],
                socket_addr: "8.8.4.4:9501".parse().unwrap(),
            };
            relay.register_peer(desc, NatTopology::PublicDirect(desc.socket_addr));
        }
        assert_eq!(relay.peer_count(), HolePunchRelay::MAX_PEERS);

        // 3. `query_mainline_dht_endpoints` verifies the 2-byte KRPC `t` transaction ID and sender.
        let router_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let attacker_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let router_addr = router_sock.local_addr().unwrap();
        let poisoned_peer: SocketAddrV4 = "6.6.6.6:9501".parse().unwrap();
        let genuine_peer: SocketAddrV4 = "8.8.8.8:9501".parse().unwrap();
        let info_hash = rendezvous_info_hash("credits-mainnet", 1, 21_000);

        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1_500];
            let (n, client_addr) = router_sock.recv_from(&mut buf).unwrap();
            let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
            assert_eq!(q.tx_id.len(), 2);

            // Attacker from an unqueried socket replays the exact `tx_id` with a poisoned peer:
            let spoof_src_reply =
                encode_get_peers_response(&q.tx_id, &[0xaa; 20], &[poisoned_peer], &[], b"");
            attacker_sock
                .send_to(&spoof_src_reply, client_addr)
                .unwrap();

            // Router sends a forged reply with wrong 2-byte `tx_id`:
            let wrong_tx = [q.tx_id[0].wrapping_add(1), q.tx_id[1]];
            let wrong_tx_reply =
                encode_get_peers_response(&wrong_tx, &[0xbb; 20], &[poisoned_peer], &[], b"");
            router_sock.send_to(&wrong_tx_reply, client_addr).unwrap();

            // Router now sends the genuine reply echoing `q.tx_id`:
            let genuine_reply =
                encode_get_peers_response(&q.tx_id, &[0xcc; 20], &[genuine_peer], &[], b"");
            router_sock.send_to(&genuine_reply, client_addr).unwrap();
        });

        let found = query_mainline_dht_endpoints(
            &[router_addr],
            &[0x55; 20],
            &info_hash,
            None,
            Duration::from_millis(400),
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(found, vec![SocketAddr::V4(genuine_peer)]);
    }
}
