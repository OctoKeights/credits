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

//! Finding peers through the public BitTorrent DHT.

use super::*;

pub(super) fn xor_dist_20(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Queries explicit DHT router socket addresses using non-blocking UDP `get_peers` walks (and
/// optional `announce_peer` when `announce_port` is `Some`), bounded strictly by `timeout`.
///
/// IPv4 routers are walked on an IPv4 socket over BEP-5 `nodes`, and IPv6 routers on an IPv6
/// socket over BEP-32 `nodes6`, side by side (each DHT answers in its own address family, and
/// an announce from an IPv6 socket puts this node in the IPv6 DHT). A family this host can't
/// open a socket for is skipped; the call fails only if neither works.
pub fn query_mainline_dht_endpoints(
    entry_routers: &[SocketAddr],
    local_node_id: &[u8; 20],
    info_hash: &[u8; 20],
    announce_port: Option<u16>,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    let v4: Vec<SocketAddr> = entry_routers
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv4)
        .collect();
    let v6: Vec<SocketAddr> = entry_routers
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv6)
        .collect();
    // Both walks run at once, so the call still takes at most `timeout`.
    let results: Vec<io::Result<Vec<SocketAddr>>> = std::thread::scope(|scope| {
        let walks: Vec<_> = [(v4, false), (v6, true)]
            .into_iter()
            .filter(|(routers, _)| !routers.is_empty())
            .map(|(routers, ipv6)| {
                scope.spawn(move || {
                    dht_walk(
                        &routers,
                        ipv6,
                        local_node_id,
                        info_hash,
                        announce_port,
                        timeout,
                    )
                })
            })
            .collect();
        walks
            .into_iter()
            .map(|w| {
                w.join()
                    .unwrap_or_else(|_| Err(io::Error::other("DHT walk panicked")))
            })
            .collect()
    });
    let mut discovered = Vec::new();
    let mut walked = false;
    let mut last_err = None;
    for result in results {
        match result {
            Ok(peers) => {
                walked = true;
                for p in peers {
                    if !discovered.contains(&p) {
                        discovered.push(p);
                    }
                }
            }
            Err(e) => last_err = Some(e),
        }
    }
    match last_err {
        Some(e) if !walked => Err(e),
        _ => Ok(discovered),
    }
}

/// One `get_peers` walk over the DHT of one address family (`ipv6`: BEP 32, else BEP 5).
fn dht_walk(
    entry_routers: &[SocketAddr],
    ipv6: bool,
    local_node_id: &[u8; 20],
    info_hash: &[u8; 20],
    announce_port: Option<u16>,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    let socket = UdpSocket::bind(if ipv6 { "[::]:0" } else { "0.0.0.0:0" })?;
    socket.set_nonblocking(true)?;

    let mut frontier: Vec<([u8; 20], SocketAddr)> =
        entry_routers.iter().map(|&sa| ([0xff; 20], sa)).collect();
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
                    let responder_src = crate::canonical_peer_addr(responder_src);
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
                    // Contacts of this walk's own family only: the other family's DHT is walked
                    // from its own socket.
                    let contacts: Vec<([u8; 20], SocketAddr)> = if ipv6 {
                        resp.nodes6
                            .iter()
                            .map(|n| (n.node_id, SocketAddr::V6(n.addr)))
                            .collect()
                    } else {
                        resp.nodes
                            .iter()
                            .map(|n| (n.node_id, SocketAddr::V4(n.addr)))
                            .collect()
                    };
                    for (node_id, sa) in contacts {
                        if !queried.contains(&sa) && !frontier.iter().any(|(_, a)| *a == sa) {
                            frontier.push((xor_dist_20(&node_id, info_hash), sa));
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
            for a in addrs {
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
