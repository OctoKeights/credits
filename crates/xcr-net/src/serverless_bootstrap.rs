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

mod dht_lookup;
mod hole_punch;
mod krpc_decode;
mod krpc_encode;
mod lan;

pub use dht_lookup::*;
pub use hole_punch::*;
pub use krpc_decode::*;
pub use krpc_encode::*;
pub use lan::*;

#[cfg(test)]
mod tests;
