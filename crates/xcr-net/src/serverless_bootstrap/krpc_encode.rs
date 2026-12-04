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

//! Writing BitTorrent DHT (KRPC) queries and replies.

use super::*;

/// Compact 26-byte BEP-5 IPv4 DHT routing contact (`[node_id: 20B][ipv4: 4B][port_be: 2B]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainlineDhtNode {
    pub node_id: [u8; 20],
    pub addr: SocketAddrV4,
}

/// Compact 38-byte BEP-32 IPv6 DHT routing contact (`[node_id: 20B][ipv6: 16B][port_be: 2B]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainlineDhtNode6 {
    pub node_id: [u8; 20],
    pub addr: SocketAddrV6,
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
    /// BEP-32 IPv6 contacts (`nodes6`), what an IPv6 DHT node answers with.
    pub nodes6: Vec<MainlineDhtNode6>,
    pub token: Option<Vec<u8>>,
    pub announced_port: Option<u16>,
    pub implied_port: bool,
}

#[inline]
pub(super) fn push_bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut num_buf = [0u8; 20];
    let s = format_usize_ascii(bytes.len(), &mut num_buf);
    out.extend_from_slice(s);
    out.push(b':');
    out.extend_from_slice(bytes);
}

#[inline]
pub(super) fn push_bencode_u64(out: &mut Vec<u8>, val: u64) {
    let mut num_buf = [0u8; 20];
    out.push(b'i');
    out.extend_from_slice(format_u64_ascii(val, &mut num_buf));
    out.push(b'e');
}

pub(super) fn format_usize_ascii(val: usize, buf: &mut [u8; 20]) -> &[u8] {
    format_u64_ascii(val as u64, buf)
}

pub(super) fn format_u64_ascii(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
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

/// Encodes a BEP-32 `get_peers` KRPC response from an IPv6 DHT node: compact 18-byte IPv6
/// `values`, 38-byte `nodes6`, and `token`.
#[must_use]
pub fn encode_get_peers_response_v6(
    tx_id: &[u8],
    responder_id: &[u8; 20],
    peers: &[SocketAddrV6],
    nodes6: &[MainlineDhtNode6],
    token: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + peers.len() * 20 + nodes6.len() * 38 + token.len());
    out.push(b'd');
    // "r": {"id", "nodes6", "token", "values"} (sorted!)
    push_bencode_bytes(&mut out, b"r");
    out.push(b'd');
    push_bencode_bytes(&mut out, b"id");
    push_bencode_bytes(&mut out, responder_id);
    if !nodes6.is_empty() {
        let mut packed = Vec::with_capacity(nodes6.len() * 38);
        for n in nodes6 {
            packed.extend_from_slice(&n.node_id);
            packed.extend_from_slice(&n.addr.ip().octets());
            packed.extend_from_slice(&n.addr.port().to_be_bytes());
        }
        push_bencode_bytes(&mut out, b"nodes6");
        push_bencode_bytes(&mut out, &packed);
    }
    if !token.is_empty() {
        push_bencode_bytes(&mut out, b"token");
        push_bencode_bytes(&mut out, token);
    }
    if !peers.is_empty() {
        push_bencode_bytes(&mut out, b"values");
        out.push(b'l');
        for peer in peers {
            let mut compact = [0u8; 18];
            compact[0..16].copy_from_slice(&peer.ip().octets());
            compact[16..18].copy_from_slice(&peer.port().to_be_bytes());
            push_bencode_bytes(&mut out, &compact);
        }
        out.push(b'e');
    }
    out.push(b'e');
    push_bencode_bytes(&mut out, b"t");
    push_bencode_bytes(&mut out, tx_id);
    push_bencode_bytes(&mut out, b"y");
    push_bencode_bytes(&mut out, b"r");
    out.push(b'e');
    out
}
