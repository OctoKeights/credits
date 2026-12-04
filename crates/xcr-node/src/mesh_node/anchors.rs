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

//! Anchor peers: a few long-standing outbound peers a node keeps across restarts.
//!
//! An attacker who wants to eclipse a node (be every peer it talks to) has two easy moments:
//! when the node restarts and dials whatever addresses it saved, and when it floods the node
//! with new peers until the good ones are pushed out. Anchors close both, without any change
//! to what goes on the wire:
//!
//! - an anchor is a peer **this node dialled** (an attacker cannot make a node dial it just
//!   by connecting), that completed the handshake, said `Hello` for this network and run, and
//!   has stayed online for at least [`ANCHOR_MIN_AGE`];
//! - at most [`MAX_ANCHORS`] are kept, at most one per network range for public addresses,
//!   longest-standing first, in [`ANCHORS_FILE`] with the identity each one proved;
//! - on start the node dials its anchors before any other address;
//! - the transport never evicts an anchor to make room for another peer
//!   (`UdpQuicEndpoint::set_peer_protected`), and a newcomer never takes an anchor's place
//!   while the anchor is healthy;
//! - an anchor is dropped only when it has had no healthy session for [`ANCHOR_GRACE`], or
//!   when the address answers with a different identity.

use super::*;

/// The anchors a node keeps, in its data folder: `address identity` per line.
pub const ANCHORS_FILE: &str = "anchors.txt";
/// Most anchors kept.
pub(super) const MAX_ANCHORS: usize = 4;
/// How long an outbound session must have been up, and online, before its peer can become an
/// anchor.
pub(super) const ANCHOR_MIN_AGE: Duration = Duration::from_secs(10 * 60);
/// How long an anchor may go without a healthy session before it is dropped. Long enough for
/// a restart of either side; short enough that a peer that has gone away frees its place.
pub(super) const ANCHOR_GRACE: Duration = Duration::from_secs(30 * 60);

/// What anchor selection needs to know about one established session.
#[derive(Clone, Copy, Debug)]
pub(super) struct SessionView {
    pub(super) addr: SocketAddr,
    pub(super) identity: Address,
    /// This node dialled the peer.
    pub(super) outbound: bool,
    /// The peer said `Hello` for this network and run.
    pub(super) greeted: bool,
    pub(super) since: Instant,
    pub(super) last_heard: Instant,
}

impl SessionView {
    fn healthy(&self, now: Instant) -> bool {
        self.greeted && now.saturating_duration_since(self.last_heard) < PEER_ONLINE_WINDOW
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Anchor {
    pub(super) addr: SocketAddr,
    pub(super) identity: Address,
    /// When it last had a healthy session (or when it was loaded).
    pub(super) last_ok: Instant,
}

/// Up to [`MAX_ANCHORS`] anchors, in the order they became anchors.
#[derive(Clone, Debug, Default)]
pub(super) struct AnchorSet {
    anchors: Vec<Anchor>,
}

/// The network range an anchor counts against: public addresses only, so local test networks
/// on one machine can still have several.
fn anchor_range(addr: &SocketAddr) -> Option<[u8; 5]> {
    xcr_net::is_public_ip(&addr.ip()).then(|| xcr_net::network_range(&addr.ip()))
}

impl AnchorSet {
    /// Reads `text` as written by [`Self::to_text`]. Lines that don't parse, repeats, and
    /// anything past [`MAX_ANCHORS`] are skipped.
    pub(super) fn from_text(text: &str, now: Instant) -> Self {
        let mut set = Self::default();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(addr), Some(identity), None) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Ok(addr), Some(identity)) = (
                addr.parse::<SocketAddr>(),
                xcr_types::decode_hex_array::<32>(identity),
            ) else {
                continue;
            };
            let identity = Address::from_bytes(identity);
            if set.anchors.len() < MAX_ANCHORS
                && !set
                    .anchors
                    .iter()
                    .any(|a| a.addr == addr || a.identity == identity)
            {
                set.anchors.push(Anchor {
                    addr,
                    identity,
                    last_ok: now,
                });
            }
        }
        set
    }

    pub(super) fn to_text(&self) -> String {
        self.anchors
            .iter()
            .map(|a| {
                format!(
                    "{} {}\n",
                    a.addr,
                    xcr_types::hex_encode(a.identity.as_bytes())
                )
            })
            .collect()
    }

    /// The anchors saved in `data_dir` ([`ANCHORS_FILE`]); none if there is no file.
    pub(super) fn load(data_dir: &Path, now: Instant) -> Self {
        fs::read_to_string(data_dir.join(ANCHORS_FILE))
            .map(|text| Self::from_text(&text, now))
            .unwrap_or_default()
    }

    /// Writes the anchors to `data_dir`, whole or not at all.
    pub(super) fn save(&self, data_dir: &Path) {
        let tmp = data_dir.join(format!("{ANCHORS_FILE}.tmp"));
        if fs::write(&tmp, self.to_text()).is_ok() {
            let _ = fs::rename(&tmp, data_dir.join(ANCHORS_FILE));
        }
    }

    pub(super) fn addrs(&self) -> Vec<SocketAddr> {
        self.anchors.iter().map(|a| a.addr).collect()
    }

    /// Drops the anchor at `addr`, if there is one (the node's own address, say).
    pub(super) fn forget(&mut self, addr: &SocketAddr) {
        self.anchors.retain(|a| a.addr != *addr);
    }

    pub(super) fn contains(&self, addr: &SocketAddr) -> bool {
        self.anchors.iter().any(|a| a.addr == *addr)
    }

    /// Brings the set up to date with the node's sessions. Anchors with a healthy session are
    /// kept; one whose address now proves another identity, or that has had no healthy session
    /// for [`ANCHOR_GRACE`], is dropped. Free places go to the longest-standing healthy
    /// outbound sessions of at least [`ANCHOR_MIN_AGE`], one per public network range.
    /// Returns the addresses dropped, and whether anything changed.
    pub(super) fn refresh(
        &mut self,
        sessions: &[SessionView],
        now: Instant,
    ) -> (Vec<SocketAddr>, bool) {
        let before = self.addrs();
        let mut dropped = Vec::new();
        self.anchors.retain_mut(|anchor| {
            let session = sessions.iter().find(|s| s.addr == anchor.addr);
            if session.is_some_and(|s| s.identity != anchor.identity) {
                dropped.push(anchor.addr);
                return false;
            }
            if session.is_some_and(|s| s.healthy(now)) {
                anchor.last_ok = now;
            }
            let keep = now.saturating_duration_since(anchor.last_ok) < ANCHOR_GRACE;
            if !keep {
                dropped.push(anchor.addr);
            }
            keep
        });

        let mut candidates: Vec<&SessionView> = sessions
            .iter()
            .filter(|s| {
                s.outbound
                    && s.healthy(now)
                    && now.saturating_duration_since(s.since) >= ANCHOR_MIN_AGE
            })
            .collect();
        candidates.sort_by_key(|s| (s.since, s.addr));
        for s in candidates {
            if self.anchors.len() >= MAX_ANCHORS {
                break;
            }
            let range = anchor_range(&s.addr);
            let taken = self.anchors.iter().any(|a| {
                a.addr == s.addr
                    || a.identity == s.identity
                    || (range.is_some() && anchor_range(&a.addr) == range)
            });
            if !taken {
                self.anchors.push(Anchor {
                    addr: s.addr,
                    identity: s.identity,
                    last_ok: now,
                });
            }
        }
        let changed = self.addrs() != before;
        (dropped, changed)
    }
}

impl NodeState {
    /// The sessions as anchor selection sees them.
    fn anchor_session_views(&self) -> Vec<SessionView> {
        self.sessions
            .iter()
            .map(|(addr, p)| SessionView {
                addr: *addr,
                identity: p.address,
                outbound: p.outbound,
                greeted: p.hello.is_some(),
                since: p.since,
                last_heard: p.last_heard,
            })
            .collect()
    }

    /// Updates the anchors from the current sessions, keeps each one protected from eviction
    /// in the transport, and saves them when they change. Run with the periodic peer sweep.
    pub(super) fn refresh_anchors(&mut self) {
        let views = self.anchor_session_views();
        let (dropped, changed) = self.anchors.refresh(&views, Instant::now());
        for addr in dropped {
            self.endpoint.set_peer_protected(addr, false);
        }
        for addr in self.anchors.addrs() {
            self.endpoint.set_peer_protected(addr, true);
            // An anchor stays on the dial list whatever else the list holds.
            self.known_targets.insert(addr);
        }
        if changed {
            self.anchors.save(&self.cfg.data_dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn id(b: u8) -> Address {
        Address::from_bytes([b; 32])
    }

    fn view(a: &str, who: u8, outbound: bool, up_for: Duration, now: Instant) -> SessionView {
        SessionView {
            addr: addr(a),
            identity: id(who),
            outbound,
            greeted: true,
            since: now - up_for,
            last_heard: now,
        }
    }

    const LONG: Duration = Duration::from_secs(3_600);

    #[test]
    fn only_long_standing_outbound_peers_become_anchors_one_per_range() {
        let now = Instant::now() + 2 * LONG;
        let sessions = [
            // Inbound: a peer that connected to us is never an anchor.
            view("8.8.8.8:9500", 1, false, LONG, now),
            // Outbound but too new.
            view("9.9.9.9:9500", 2, true, ANCHOR_MIN_AGE / 2, now),
            // Outbound, long-standing, but no `Hello`.
            SessionView {
                greeted: false,
                ..view("1.1.1.1:9500", 3, true, LONG, now)
            },
            // Good, and two of them share a /16.
            view("20.1.0.1:9500", 4, true, LONG, now),
            view("20.1.9.9:9500", 5, true, LONG + Duration::from_secs(5), now),
            view("30.0.0.1:9500", 6, true, ANCHOR_MIN_AGE, now),
            view("40.0.0.1:9500", 7, true, LONG * 2, now),
            view("50.0.0.1:9500", 8, true, LONG, now),
        ];
        let mut set = AnchorSet::default();
        let (dropped, changed) = set.refresh(&sessions, now);
        assert!(dropped.is_empty() && changed);
        // Longest-standing first, one per /16, at most four.
        assert_eq!(
            set.addrs(),
            vec![
                addr("40.0.0.1:9500"),
                addr("20.1.9.9:9500"),
                addr("50.0.0.1:9500"),
                addr("30.0.0.1:9500"),
            ]
        );
        // The same sessions again change nothing.
        assert_eq!(set.refresh(&sessions, now), (vec![], false));
    }

    #[test]
    fn newcomers_never_displace_a_healthy_anchor() {
        let now = Instant::now() + 4 * LONG;
        let mut set = AnchorSet::default();
        let first: Vec<SessionView> = (1..=4)
            .map(|i| view(&format!("{}.0.0.1:9500", 10 * i), i, true, LONG, now))
            .collect();
        set.refresh(&first, now);
        let anchors = set.addrs();
        assert_eq!(anchors.len(), MAX_ANCHORS);

        // A hundred peers that have been up even longer arrive; the anchors stay.
        let mut crowd = first.clone();
        crowd.extend(
            (0..100).map(|i| view(&format!("100.{i}.0.1:9500"), 100 + i, true, 3 * LONG, now)),
        );
        assert_eq!(set.refresh(&crowd, now), (vec![], false));
        assert_eq!(set.addrs(), anchors);

        // An anchor that goes quiet keeps its place through the grace period...
        let mut quiet = crowd.clone();
        quiet.retain(|s| s.addr != anchors[0]);
        let later = now + ANCHOR_GRACE - Duration::from_secs(1);
        let still: Vec<SessionView> = quiet
            .iter()
            .map(|s| SessionView {
                last_heard: later,
                ..*s
            })
            .collect();
        assert_eq!(set.refresh(&still, later), (vec![], false));
        assert!(set.contains(&anchors[0]));
        // ...and only after it is replaced, by the longest-standing healthy outbound peer.
        let after = now + ANCHOR_GRACE + Duration::from_secs(1);
        let still: Vec<SessionView> = quiet
            .iter()
            .map(|s| SessionView {
                last_heard: after,
                ..*s
            })
            .collect();
        let (dropped, changed) = set.refresh(&still, after);
        assert_eq!(dropped, vec![anchors[0]]);
        assert!(changed);
        assert_eq!(set.addrs().len(), MAX_ANCHORS);
        assert!(!set.contains(&anchors[0]));
    }

    #[test]
    fn an_anchor_address_that_proves_another_identity_is_dropped() {
        let now = Instant::now() + 2 * LONG;
        let mut set = AnchorSet::default();
        set.refresh(&[view("40.0.0.1:9500", 7, true, LONG, now)], now);
        assert!(set.contains(&addr("40.0.0.1:9500")));
        // Someone else now answers at that address: it is not the peer we trusted.
        let impostor = view("40.0.0.1:9500", 99, true, LONG, now);
        let (dropped, _) = set.refresh(&[impostor], now);
        assert_eq!(dropped, vec![addr("40.0.0.1:9500")]);
        // The new identity's own session has been up long enough, so it may take the place,
        // as itself: the anchor never vouches for anyone but the identity it recorded.
        assert_eq!(set.anchors.len(), 1);
        assert_eq!(set.anchors[0].identity, id(99));
        // A fresh impostor session does not.
        let mut set = AnchorSet::default();
        set.refresh(&[view("40.0.0.1:9500", 7, true, LONG, now)], now);
        let fresh = view("40.0.0.1:9500", 99, true, Duration::from_secs(1), now);
        let (dropped, _) = set.refresh(&[fresh], now);
        assert_eq!(dropped, vec![addr("40.0.0.1:9500")]);
        assert!(set.addrs().is_empty());
    }

    #[test]
    fn anchors_survive_a_restart_and_bad_lines_are_skipped() {
        let now = Instant::now() + 2 * LONG;
        let mut set = AnchorSet::default();
        set.refresh(
            &[
                view("40.0.0.1:9500", 7, true, LONG, now),
                view("[2001:db8::1]:9500", 8, true, LONG, now),
            ],
            now,
        );
        let mut text = set.to_text();
        text.push_str("not an anchor\n40.0.0.1:9500 00\n9.9.9.9:1 zz\n");
        text.push_str(&format!("40.0.0.1:9500 {}\n", "11".repeat(32)));
        for i in 0..10 {
            text.push_str(&format!(
                "50.0.{i}.1:9500 {}\n",
                format!("{:02x}", 20 + i).repeat(32)
            ));
        }
        let later = Instant::now();
        let loaded = AnchorSet::from_text(&text, later);
        assert_eq!(loaded.anchors.len(), MAX_ANCHORS);
        assert_eq!(&loaded.addrs()[..2], &set.addrs()[..]);
        assert_eq!(loaded.anchors[0].identity, id(7));
        assert!(loaded.anchors.iter().all(|a| a.last_ok == later));

        let dir = std::env::temp_dir().join(format!(
            "xcr-anchors-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&dir).unwrap();
        assert!(AnchorSet::load(&dir, later).addrs().is_empty());
        set.save(&dir);
        assert_eq!(AnchorSet::load(&dir, later).addrs(), set.addrs());
        let _ = fs::remove_dir_all(&dir);
    }
}
