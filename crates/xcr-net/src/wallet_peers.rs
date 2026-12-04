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

//! **A wallet's own list of nodes.**
//!
//! A wallet that doesn't run a node (Credits Mobile, the command line, Credits Desktop while it
//! isn't earning) still shouldn't depend on any particular server. It keeps its own list:
//!
//! - **Introductions from several places.** Nodes it already knows, nodes on the same network,
//!   nodes added by hand, and only then the built-in list. Each is asked for peers
//!   ([`NodeRpcRequest::GetPeers`]); no one introducer supplies more than a few, and no network
//!   range more than a couple, so a single bad node can't surround the wallet with its friends.
//! - **Built-in nodes only introduce.** Requests go to the nodes the wallet was introduced to;
//!   a built-in node is used for requests only while nothing else is known.
//! - **A second opinion.** [`PeerBook::second_opinion`] picks a node from a different range,
//!   introduced by someone else, to check an answer against.
//! - **Saved.** The list is written to a file, so the next start needs no introductions at all.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::dht::{is_public_ip, network_range};
use crate::rpc::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use crate::{ChannelTag, UdpQuicEndpoint};

/// Where a wallet heard of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSource {
    /// Built into the app: for introductions only.
    BuiltIn,
    /// Added by the user (typed or scanned).
    AddedByHand,
    /// Found on the same local network.
    Nearby,
    /// Introduced by the node at this address.
    IntroducedBy(SocketAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WalletPeer {
    addr: SocketAddr,
    source: PeerSource,
    /// Failures in a row; a node that fails [`DROP_AFTER_FAILURES`] times is forgotten (unless
    /// built in or added by hand).
    failures: u32,
}

/// Enough peers that no introduction is needed.
pub const ENOUGH_PEERS: usize = 6;
/// Most peers kept.
const MAX_PEERS: usize = 64;
/// Most peers taken from one introducer at a time.
const PER_INTRODUCER: usize = 8;
/// Most public peers from one network range.
const PER_RANGE: usize = 2;
/// Introducers asked at a time.
const INTRODUCERS: usize = 3;
const DROP_AFTER_FAILURES: u32 = 3;

/// A wallet's list of nodes on one network. Not shared between threads by itself: wrap it in a
/// mutex where several need it.
#[derive(Clone, Debug)]
pub struct PeerBook {
    file: Option<PathBuf>,
    built_in: Vec<SocketAddr>,
    peers: Vec<WalletPeer>,
    current: Option<SocketAddr>,
}

impl PeerBook {
    /// The list saved in `file` (if any), with `built_in` for introductions. With no file the
    /// list lives only in memory.
    pub fn open(file: Option<PathBuf>, built_in: &[SocketAddr]) -> Self {
        let mut book = Self {
            file,
            built_in: built_in.to_vec(),
            peers: Vec::new(),
            current: None,
        };
        if let Some(text) = book.file.as_ref().and_then(|f| fs::read_to_string(f).ok()) {
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                let (Some(addr), source) =
                    (parts.next().and_then(|a| a.parse().ok()), parts.next())
                else {
                    continue;
                };
                let source = match source {
                    Some("hand") => PeerSource::AddedByHand,
                    Some("nearby") => PeerSource::Nearby,
                    Some(by) => by
                        .strip_prefix("via=")
                        .and_then(|a| a.parse().ok())
                        .map_or(PeerSource::Nearby, PeerSource::IntroducedBy),
                    None => PeerSource::Nearby,
                };
                book.insert(addr, source);
            }
        }
        for addr in built_in {
            book.insert(*addr, PeerSource::BuiltIn);
        }
        book
    }

    fn insert(&mut self, addr: SocketAddr, source: PeerSource) -> bool {
        if let Some(p) = self.peers.iter_mut().find(|p| p.addr == addr) {
            // Being added by hand outranks any other way of hearing of a node.
            if source == PeerSource::AddedByHand {
                p.source = source;
            }
            return false;
        }
        if self.peers.len() >= MAX_PEERS && source != PeerSource::AddedByHand {
            return false;
        }
        self.peers.push(WalletPeer {
            addr,
            source,
            failures: 0,
        });
        true
    }

    /// Adds a node the user typed or scanned. It's kept even after failures.
    pub fn add_by_hand(&mut self, addr: SocketAddr) {
        self.insert(addr, PeerSource::AddedByHand);
        self.save();
    }

    /// Adds a node found on the same local network.
    pub fn add_nearby(&mut self, addr: SocketAddr) {
        if self.insert(addr, PeerSource::Nearby) {
            self.save();
        }
    }

    /// Every node on the list, built-in ones last.
    pub fn known(&self) -> Vec<(SocketAddr, PeerSource)> {
        let mut out: Vec<_> = self.peers.iter().map(|p| (p.addr, p.source)).collect();
        out.sort_by_key(|(_, s)| *s == PeerSource::BuiltIn);
        out
    }

    fn usable(&self) -> impl Iterator<Item = &WalletPeer> {
        self.peers
            .iter()
            .filter(|p| p.source != PeerSource::BuiltIn && p.failures < DROP_AFTER_FAILURES)
    }

    /// Whether the list is short enough to ask for introductions.
    pub fn needs_introductions(&self) -> bool {
        self.usable().count() < ENOUGH_PEERS
    }

    /// Asks up to [`INTRODUCERS`] nodes for peers with `ask`, nodes already introduced or added
    /// first and the built-in ones last, and keeps a varied few from each answer. Returns how
    /// many new peers it learned.
    pub fn introduce(
        &mut self,
        mut ask: impl FnMut(SocketAddr) -> Option<Vec<SocketAddr>>,
    ) -> usize {
        let mut introducers: Vec<SocketAddr> = self.usable().map(|p| p.addr).collect();
        introducers.extend(self.built_in.iter().copied());
        introducers.dedup();
        let mut learned = 0;
        let mut asked = 0;
        for introducer in introducers {
            if asked >= INTRODUCERS {
                break;
            }
            let Some(offered) = ask(introducer) else {
                self.failed(introducer);
                continue;
            };
            asked += 1;
            self.worked(introducer);
            let mut taken = 0;
            for addr in offered {
                if taken >= PER_INTRODUCER {
                    break;
                }
                // A node on the public internet only hears of public nodes; a few per range.
                if is_public_ip(&introducer.ip()) && !is_public_ip(&addr.ip()) {
                    continue;
                }
                if is_public_ip(&addr.ip()) && self.in_range(&addr) >= PER_RANGE {
                    continue;
                }
                if self.insert(addr, PeerSource::IntroducedBy(introducer)) {
                    taken += 1;
                    learned += 1;
                }
            }
        }
        if learned > 0 {
            self.save();
        }
        learned
    }

    /// [`Self::introduce`], asking over the network.
    pub fn introduce_over_rpc(&mut self, timeout: Duration) -> usize {
        self.introduce(|node| {
            match rpc_call(
                node,
                &NodeRpcRequest::GetPeers {
                    limit: crate::rpc::MAX_PEERS_IN_REPLY as u16,
                },
                timeout,
            ) {
                Ok(NodeRpcResponse::Peers { peers }) => Some(peers),
                _ => None,
            }
        })
    }

    fn in_range(&self, addr: &SocketAddr) -> usize {
        let range = network_range(&addr.ip());
        self.peers
            .iter()
            .filter(|p| p.source != PeerSource::BuiltIn && network_range(&p.addr.ip()) == range)
            .count()
    }

    /// The node to send requests to: the one in use if it still works, else one the wallet was
    /// introduced to or added (spread over ranges by `entropy`), else a built-in one.
    pub fn current(&mut self, entropy: &[u8; 32]) -> Option<SocketAddr> {
        if let Some(c) = self.current
            && self.usable().any(|p| p.addr == c)
        {
            return Some(c);
        }
        let candidates: Vec<SocketAddr> = self.usable().map(|p| p.addr).collect();
        let pick = crate::dht::varied_sample(&candidates, 1, None, entropy)
            .first()
            .copied()
            .or_else(|| self.built_in.first().copied());
        self.current = pick;
        pick
    }

    /// A node to check an answer from `than` against: introduced by someone else and in another
    /// network range where possible.
    pub fn second_opinion(&self, than: SocketAddr, entropy: &[u8; 32]) -> Option<SocketAddr> {
        let source_of = |a: SocketAddr| self.peers.iter().find(|p| p.addr == a).map(|p| p.source);
        let than_source = source_of(than);
        let than_range = network_range(&than.ip());
        let others: Vec<&WalletPeer> = self
            .usable()
            .filter(|p| p.addr != than && p.addr != than_source_addr(than_source))
            .collect();
        let best: Vec<SocketAddr> = others
            .iter()
            .filter(|p| {
                Some(p.source) != than_source
                    && (!is_public_ip(&p.addr.ip()) || network_range(&p.addr.ip()) != than_range)
            })
            .map(|p| p.addr)
            .collect();
        let pool: Vec<SocketAddr> = if best.is_empty() {
            others.iter().map(|p| p.addr).collect()
        } else {
            best
        };
        crate::dht::varied_sample(&pool, 1, None, entropy)
            .first()
            .copied()
    }

    /// `addr` answered.
    pub fn worked(&mut self, addr: SocketAddr) {
        if let Some(p) = self.peers.iter_mut().find(|p| p.addr == addr) {
            p.failures = 0;
        }
    }

    /// `addr` didn't answer, or answered wrongly: move off it, and forget it after a few times
    /// (built-in and hand-added nodes are only set aside).
    pub fn failed(&mut self, addr: SocketAddr) {
        if self.current == Some(addr) {
            self.current = None;
        }
        let Some(i) = self.peers.iter().position(|p| p.addr == addr) else {
            return;
        };
        self.peers[i].failures += 1;
        let p = &self.peers[i];
        if p.failures >= DROP_AFTER_FAILURES
            && !matches!(p.source, PeerSource::BuiltIn | PeerSource::AddedByHand)
        {
            self.peers.remove(i);
            self.save();
        }
    }

    /// Writes the list (built-in nodes aside) to its file, whole or not at all.
    pub fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        let text: String = self
            .peers
            .iter()
            .filter(|p| p.source != PeerSource::BuiltIn)
            .map(|p| {
                let source = match p.source {
                    PeerSource::AddedByHand => "hand".to_owned(),
                    PeerSource::Nearby | PeerSource::BuiltIn => "nearby".to_owned(),
                    PeerSource::IntroducedBy(by) => format!("via={by}"),
                };
                format!("{} {source}\n", p.addr)
            })
            .collect();
        let tmp = file.with_extension("tmp");
        if xcr_durable_fs::write_synced(&tmp, text.as_bytes()).is_ok() {
            let _ = xcr_durable_fs::rename_durably(&tmp, file);
        }
    }

    /// How many peers each introducer supplied, for display and tests.
    pub fn introduced_counts(&self) -> BTreeMap<SocketAddr, usize> {
        let mut out = BTreeMap::new();
        for p in &self.peers {
            if let PeerSource::IntroducedBy(by) = p.source {
                *out.entry(by).or_insert(0) += 1;
            }
        }
        out
    }
}

/// Asks every node on the local network for introductions (an IPv4 broadcast to `ports`), and
/// returns the ones that answered within `wait`. Some systems don't let an app broadcast (iOS
/// without the multicast entitlement); then this finds nothing, and introductions come from
/// elsewhere.
pub fn find_nearby_nodes(ports: &[u16], wait: Duration) -> Vec<SocketAddr> {
    let Ok(mut ep) = UdpQuicEndpoint::bind(
        SocketAddr::from(([0, 0, 0, 0], 0)),
        0xc11e_0002,
        Duration::from_millis(200),
    ) else {
        return Vec::new();
    };
    if ep.set_broadcast(true).is_err() {
        return Vec::new();
    }
    // Asking for no peers: the answer itself shows a node is there.
    let payload = NodeRpcRequest::GetPeers { limit: 0 }.encode();
    for port in ports {
        let _ = ep.send_1rtt_raw(
            SocketAddr::from(([255, 255, 255, 255], *port)),
            ChannelTag::ClientRpcRequest,
            &payload,
        );
    }
    let deadline = std::time::Instant::now() + wait;
    let mut found = Vec::new();
    while std::time::Instant::now() < deadline {
        let Ok((src, pkt)) = ep.recv_packet() else {
            continue;
        };
        let f = pkt.frame;
        let answered = f.channel == ChannelTag::ClientRpcResponse
            && matches!(
                NodeRpcResponse::decode(&f.payload),
                Some(NodeRpcResponse::Peers { .. })
            );
        if answered && !found.contains(&src) {
            found.push(src);
        }
    }
    found
}

fn than_source_addr(source: Option<PeerSource>) -> SocketAddr {
    match source {
        // Don't ask the node that introduced the one being checked.
        Some(PeerSource::IntroducedBy(by)) => by,
        _ => SocketAddr::from(([0, 0, 0, 0], 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn built_in_nodes_only_introduce_once_others_are_known() {
        let seed = a("1.1.1.1:9501");
        let mut book = PeerBook::open(None, &[seed]);
        // Nothing else known: the built-in node is all there is.
        assert_eq!(book.current(&[0; 32]), Some(seed));
        assert!(book.needs_introductions());
        let learned = book.introduce(|n| {
            (n == seed).then(|| {
                vec![
                    a("8.8.8.1:9501"),
                    a("9.9.9.1:9501"),
                    a("149.112.112.9:9501"),
                ]
            })
        });
        assert_eq!(learned, 3);
        // From now on requests go to introduced nodes, never the built-in one.
        for i in 0..16u8 {
            let c = book.current(&[i; 32]).unwrap();
            assert_ne!(c, seed);
            book.failed(c);
            book.worked(c);
        }
    }

    #[test]
    fn one_introducer_cannot_fill_the_list() {
        let bad = a("1.1.1.1:9501");
        let mut book = PeerBook::open(None, &[bad]);
        // The introducer offers thirty friends, twenty of them in one /16, plus private
        // addresses a public node has no business handing out.
        book.introduce(|_| {
            let mut v: Vec<SocketAddr> = (0..20)
                .map(|i| SocketAddr::from(([8, 8, 4, i], 9501)))
                .collect();
            v.extend((0..10).map(|i| SocketAddr::from(([167, 172 + i, 2, 1], 9501))));
            v.push(a("10.0.0.5:9501"));
            v.push(a("127.0.0.1:9501"));
            Some(v)
        });
        let got: Vec<SocketAddr> = book
            .known()
            .into_iter()
            .filter(|(_, s)| *s != PeerSource::BuiltIn)
            .map(|(a, _)| a)
            .collect();
        assert!(got.len() <= PER_INTRODUCER, "{got:?}");
        let crowded = got
            .iter()
            .filter(|p| p.to_string().starts_with("8.8."))
            .count();
        assert!(crowded <= PER_RANGE, "{got:?}");
        assert!(got.iter().all(|p| is_public_ip(&p.ip())), "{got:?}");
    }

    #[test]
    fn a_second_opinion_comes_from_someone_else() {
        let (i1, i2) = (a("1.1.1.1:9501"), a("8.8.8.1:9501"));
        let mut book = PeerBook::open(None, &[i1, i2]);
        book.introduce(|n| {
            Some(if n == i1 {
                vec![a("9.9.9.10:9501"), a("9.9.9.11:9501")]
            } else {
                vec![a("149.112.112.10:9501")]
            })
        });
        let checked = a("9.9.9.10:9501");
        for i in 0..8u8 {
            let other = book.second_opinion(checked, &[i; 32]).unwrap();
            // Not the node itself, not its introducer, not its sibling from the same
            // introducer and range.
            assert_eq!(other, a("149.112.112.10:9501"));
        }
    }

    #[test]
    fn the_list_is_saved_and_failing_nodes_are_forgotten() {
        let dir = std::env::temp_dir().join(format!("xcr-wallet-peers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("peers-testnet.txt");
        let seed = a("1.1.1.1:9501");
        let mine = a("8.8.8.77:9501");
        let mut book = PeerBook::open(Some(file.clone()), &[seed]);
        book.add_by_hand(mine);
        book.introduce(|_| Some(vec![a("9.9.9.1:9501")]));
        let reopened = PeerBook::open(Some(file.clone()), &[seed]);
        let known: Vec<_> = reopened.known();
        assert!(known.contains(&(mine, PeerSource::AddedByHand)));
        assert!(known.contains(&(a("9.9.9.1:9501"), PeerSource::IntroducedBy(mine))));
        // Three failures and an introduced node is gone; a hand-added one stays.
        let mut book = reopened;
        for _ in 0..DROP_AFTER_FAILURES {
            book.failed(a("9.9.9.1:9501"));
            book.failed(mine);
        }
        let known: Vec<_> = PeerBook::open(Some(file), &[seed]).known();
        assert!(!known.iter().any(|(p, _)| *p == a("9.9.9.1:9501")));
        assert!(known.iter().any(|(p, _)| *p == mine));
        let _ = fs::remove_dir_all(&dir);
    }
}
