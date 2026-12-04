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

//! Finding peers on the same local network by multicast beacon.

use super::*;

pub(super) fn compute_lan_chain_tag(chain_id: &str, run: u32) -> [u8; 16] {
    let h = domain_hash(
        "XCR.SERVERLESS.LAN_BEACON_TAG.V1",
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    );
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&h.0[..16]);
    tag
}

pub(super) fn compute_lan_mac(chain_id: &str, run: u32, header_and_body: &[u8]) -> [u8; 8] {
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
    pub(super) socket: UdpSocket,
    pub(super) target_addr: SocketAddr,
    pub(super) chain_id: String,
    pub(super) run: u32,
    pub(super) local_address: Address,
    pub(super) static_x25519: [u8; 32],
    pub(super) p2p_port: u16,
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
