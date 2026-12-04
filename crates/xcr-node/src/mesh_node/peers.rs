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

//! Peers: configuration, established sessions, the saved-peers file, handshakes and encrypted sends.

use super::*;

/// Configuration for a standalone P2P mesh validator / laptop participant node.
#[derive(Clone, Debug)]
pub struct MeshPeerConfig {
    pub network: NetworkProfile,
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub seed_peers: Vec<SocketAddr>,
    pub min_quorum_peers: usize,
    pub epoch_interval: Duration,
    /// Rule table to run instead of the release's own for `network`, for multi-node upgrade
    /// tests (`RuleSchedule::with_local_test_activation`, refused on mainnet). `None` everywhere
    /// else.
    pub rules: Option<RuleSchedule>,
}

pub(super) struct EstablishedPeer {
    pub(super) address: Address,
    pub(super) static_x25519: [u8; 32],
    pub(super) cipher: SessionCipher,
    /// When this peer last sent us a frame we could decrypt.
    pub(super) last_heard: Instant,
    /// `(protocol_version, max_known_version, build_number)` from its `Hello`, if it sent one
    /// (releases from before `Hello` never do).
    pub(super) hello: Option<(u16, u16, u64)>,
    /// We sent our `Hello` on this session.
    pub(super) hello_sent: bool,
    /// When we last sent it: sent again every [`HELLO_RESEND`] until the peer's arrives, since
    /// one lost datagram must not cut two nodes off from each other.
    pub(super) hello_sent_at: Instant,
    /// When the session was set up: a peer that hasn't said `Hello` within [`HELLO_DEADLINE`]
    /// is dropped.
    pub(super) since: Instant,
    /// This node dialled the peer (it answered our handshake), rather than the peer dialling
    /// us. Only such peers can become anchors ([`super::anchors`]).
    pub(super) outbound: bool,
}

/// How long a new session may go without the peer's `Hello`. Until it arrives nothing else the
/// peer sends is taken; a peer that never sends one (a release from before `Hello`, or a node
/// still on an earlier run) is dropped and not dialled again for [`HELLO_BACKOFF`].
pub(super) const HELLO_DEADLINE: Duration = Duration::from_secs(10);
pub(super) const HELLO_BACKOFF: Duration = Duration::from_secs(600);
/// How often a node sends its `Hello` again while the peer's hasn't arrived.
pub(super) const HELLO_RESEND: Duration = Duration::from_secs(2);

/// The peers a node saved last time it ran, in its data folder: it dials them first, so after the
/// first run it needs neither its seed list nor any particular server.
pub const PEERS_FILE: &str = "peers.txt";
/// Most peers saved. The list is written when it changes, checked every 30 seconds.
pub(super) const SAVED_PEERS_MAX: usize = 128;
/// Most addresses kept to dial. A peer can only suggest a few at a time, but many of them could
/// otherwise grow the list without bound.
pub(super) const MAX_KNOWN_TARGETS: usize = 512;
/// Most peers from one network range in a wallet's introductions ([`xcr_net::varied_sample`]).
pub(super) const PEERS_PER_RANGE: usize = 2;

/// A peer counts as online if we heard from it this recently. Validators gossip every epoch
/// (60 s on the public testnet), so a live peer is never quiet for this long.
pub(super) const PEER_ONLINE_WINDOW: Duration = Duration::from_secs(180);
/// Sessions silent for this long are dropped. A peer that comes back re-handshakes.
pub(super) const PEER_SESSION_IDLE_DROP: Duration = Duration::from_secs(600);
/// How long a session must have carried nothing this node could open before a packet it
/// cannot open, from that address, makes it handshake again.
pub(super) const REHANDSHAKE_SILENCE: Duration = Duration::from_secs(20);
/// The shortest gap between two such handshakes toward one address.
pub(super) const REHANDSHAKE_EVERY: Duration = Duration::from_secs(10);
/// How far back the "peers seen" count looks.
pub(super) const PEER_SEEN_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// Distinct peer identities (one per node, however many sockets it used) heard from within
/// `window`.
pub(super) fn peers_heard_within(
    sessions: &BTreeMap<SocketAddr, EstablishedPeer>,
    window: Duration,
) -> u32 {
    sessions
        .values()
        .filter(|p| p.last_heard.elapsed() < window)
        .map(|p| p.address)
        .collect::<BTreeSet<_>>()
        .len() as u32
}

/// The peers saved in `data_dir` last time ([`PEERS_FILE`]); none if there's no list yet.
pub(super) fn load_saved_peers(data_dir: &Path) -> Vec<SocketAddr> {
    fs::read_to_string(data_dir.join(PEERS_FILE))
        .map(|text| {
            text.lines()
                .filter_map(|l| l.trim().parse().ok())
                .take(SAVED_PEERS_MAX)
                .collect()
        })
        .unwrap_or_default()
}

/// Writes `peers` to `data_dir` ([`PEERS_FILE`]), whole or not at all.
pub(super) fn save_peers(data_dir: &Path, peers: &[SocketAddr]) {
    if peers.is_empty() {
        return;
    }
    let text: String = peers.iter().map(|p| format!("{p}\n")).collect();
    let tmp = data_dir.join(format!("{PEERS_FILE}.tmp"));
    if xcr_durable_fs::write_synced(&tmp, text.as_bytes()).is_ok() {
        let _ = xcr_durable_fs::rename_durably(&tmp, &data_dir.join(PEERS_FILE));
    }
}

/// Starts a handshake with `target_addr`: flight 1, behind the cookie the target handed us.
/// Without a fresh cookie it asks for one instead (one full-size datagram, at most once a
/// second); the dial loop starts the handshake once the cookie has arrived.
pub(super) fn initiate_handshake(
    endpoint: &mut UdpQuicEndpoint,
    identity: &PeerIdentity,
    network_id: &Hash32,
    target_addr: SocketAddr,
    pending: &mut BTreeMap<SocketAddr, (InitiatorHandshake, Instant)>,
    counter: &mut u64,
) -> io::Result<()> {
    let Some(cookie) = endpoint.peer_cookie(&target_addr) else {
        endpoint.request_cookie(target_addr)?;
        return Ok(());
    };
    *counter = counter.wrapping_add(1);
    let ent = domain_hash(
        "XCR.MESH.HS_INIT.V1",
        &[
            &counter.to_le_bytes(),
            &target_addr.port().to_le_bytes(),
            &xcr_crypto::os_random_32(),
        ],
    )
    .0;
    let (state, init_msg) = InitiatorHandshake::start(identity, network_id, &ent);
    pending.insert(target_addr, (state, Instant::now()));
    let payload = P2pHandshakePacket::Init {
        cookie,
        init: init_msg,
    }
    .encode();
    endpoint.send_1rtt_raw(target_addr, ChannelTag::P2pHandshake, &payload)?;
    Ok(())
}

pub(super) fn send_encrypted(
    endpoint: &mut UdpQuicEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    peer_addr: SocketAddr,
    msg: &P2pMessage,
) -> io::Result<()> {
    if let Some(peer) = sessions.get_mut(&peer_addr) {
        let sealed = peer.cipher.seal(&msg.encode());
        endpoint.send_1rtt_raw(peer_addr, ChannelTag::P2pEncryptedMesh, &sealed)?;
    }
    Ok(())
}
