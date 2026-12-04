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

//! Reading bencoded KRPC replies, within fixed limits on depth and size.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum BencodeVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BencodeVal<'a>>),
    Dict(Vec<(&'a [u8], BencodeVal<'a>)>),
}

impl<'a> BencodeVal<'a> {
    pub(super) fn get_bytes(&self, key: &[u8]) -> Option<&'a [u8]> {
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

    pub(super) fn get_int(&self, key: &[u8]) -> Option<i64> {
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

    pub(super) fn get_list(&self, key: &[u8]) -> Option<&[BencodeVal<'a>]> {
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

    pub(super) fn get_dict(&self, key: &[u8]) -> Option<&BencodeVal<'a>> {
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

pub(super) fn parse_bencode_bytes<'a>(input: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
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

pub(super) fn parse_bencode_value<'a>(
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
/// IPv4 (and 18-byte IPv6) `values`, 26-byte `nodes`, 38-byte BEP-32 `nodes6`, `token`, and
/// query arguments.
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
            if let Some(nodes_raw) = r_dict.get_bytes(b"nodes6")
                && nodes_raw.len() % 38 == 0
            {
                for chunk in nodes_raw.as_chunks::<38>().0 {
                    let node_id: [u8; 20] = chunk[0..20].try_into().ok()?;
                    let octets: [u8; 16] = chunk[20..36].try_into().ok()?;
                    let ip = Ipv6Addr::from(octets);
                    let port = u16::from_be_bytes([chunk[36], chunk[37]]);
                    if port != 0 && !ip.is_unspecified() && !ip.is_multicast() {
                        out.nodes6.push(MainlineDhtNode6 {
                            node_id,
                            addr: SocketAddrV6::new(ip, port, 0, 0),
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
