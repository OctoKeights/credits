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

//! Reliable gossip: frames kept and re-sent until peers acknowledge them, and the broadcast helpers.

use super::*;

/// How long to wait for a gossip acknowledgement before sending the message again.
pub(super) const GOSSIP_RETRY: Duration = Duration::from_millis(400);
/// Sends of one gossip message to one peer before giving up on it.
pub(super) const GOSSIP_ATTEMPTS: u8 = 6;
/// Unacknowledged gossip kept at once, across peers; the oldest is dropped beyond this.
pub(super) const MAX_PENDING_GOSSIP: usize = 4_096;
/// Gossip ids remembered per node to drop duplicates (retransmits whose ack was lost).
pub(super) const SEEN_GOSSIP: usize = 8_192;

/// Reliable delivery for state gossip: account registrations, contract operations (including
/// private-pool transactions) and stealth announcements.
///
/// These were sent once, and a lost datagram lost the whole message: a private-pool
/// transaction is about 50 KB, 45 datagrams, and nothing else ever repaired it, so a peer could
/// miss it for good (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.5). Now each copy carries an id;
/// the receiver acknowledges it and drops duplicates, and the sender sends it again every
/// [`GOSSIP_RETRY`] until it is acknowledged or [`GOSSIP_ATTEMPTS`] are used up. Each attempt is
/// sealed afresh, so the session cipher's replay window never rejects a retransmission.
pub(super) struct GossipOutbox {
    pub(super) next_id: u64,
    pub(super) pending: BTreeMap<(SocketAddr, u64), PendingGossip>,
    pub(super) seen: BTreeSet<(SocketAddr, u64)>,
    pub(super) seen_order: VecDeque<(SocketAddr, u64)>,
}

pub(super) struct PendingGossip {
    pub(super) payload: Arc<Vec<u8>>,
    pub(super) sent_at: Instant,
    pub(super) attempts: u8,
}

impl GossipOutbox {
    pub(super) fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id,
            pending: BTreeMap::new(),
            seen: BTreeSet::new(),
            seen_order: VecDeque::new(),
        }
    }

    /// Records a message sent to `peer` and returns its id.
    pub(super) fn track(&mut self, peer: SocketAddr, payload: Arc<Vec<u8>>, now: Instant) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.pending.len() >= MAX_PENDING_GOSSIP
            && let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.sent_at)
                .map(|(k, _)| *k)
        {
            self.pending.remove(&oldest);
        }
        self.pending.insert(
            (peer, id),
            PendingGossip {
                payload,
                sent_at: now,
                attempts: 1,
            },
        );
        id
    }

    pub(super) fn acked(&mut self, peer: SocketAddr, id: u64) {
        self.pending.remove(&(peer, id));
    }

    /// `true` the first time `(peer, id)` arrives; `false` for a retransmitted duplicate.
    pub(super) fn first_delivery(&mut self, peer: SocketAddr, id: u64) -> bool {
        if !self.seen.insert((peer, id)) {
            return false;
        }
        self.seen_order.push_back((peer, id));
        while self.seen_order.len() > SEEN_GOSSIP {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    /// Messages to send again now; gives up on those that have used all their attempts.
    pub(super) fn due(&mut self, now: Instant) -> Vec<(SocketAddr, P2pMessage)> {
        self.pending.retain(|_, p| {
            p.attempts < GOSSIP_ATTEMPTS || now.saturating_duration_since(p.sent_at) < GOSSIP_RETRY
        });
        let mut out = Vec::new();
        for (&(peer, id), p) in &mut self.pending {
            if now.saturating_duration_since(p.sent_at) >= GOSSIP_RETRY {
                p.sent_at = now;
                p.attempts += 1;
                out.push((
                    peer,
                    P2pMessage::ReliableGossip {
                        id,
                        payload: (*p.payload).clone(),
                    },
                ));
            }
        }
        out
    }
}

/// Sends state gossip to every session except `exclude`, each copy tracked until acknowledged.
pub(super) fn broadcast_reliable(
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    outbox: &mut GossipOutbox,
    exclude: Option<SocketAddr>,
    msg: &P2pMessage,
) {
    let payload = Arc::new(msg.encode());
    let now = Instant::now();
    let targets: Vec<SocketAddr> = sessions
        .keys()
        .copied()
        .filter(|&a| Some(a) != exclude)
        .collect();
    for addr in targets {
        let id = outbox.track(addr, Arc::clone(&payload), now);
        let wrapped = P2pMessage::ReliableGossip {
            id,
            payload: (*payload).clone(),
        };
        let _ = send_encrypted(endpoint, sessions, addr, &wrapped);
    }
}

pub(super) fn broadcast_encrypted(
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    exclude: Option<SocketAddr>,
    msg: &P2pMessage,
) {
    let has_target = sessions.keys().any(|&addr| Some(addr) != exclude);
    if !has_target {
        return;
    }
    let encoded = msg.encode();
    for (&addr, peer) in sessions.iter_mut() {
        if Some(addr) == exclude {
            continue;
        }
        let sealed = peer.cipher.seal(&encoded);
        let _ = endpoint.send_1rtt_raw(addr, ChannelTag::P2pEncryptedMesh, &sealed);
    }
}
