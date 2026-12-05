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

#![forbid(unsafe_code)]
//! UDP datagram transport (`XQ02`), the Kademlia DHT, NAT traversal, the
//! encrypted peer mesh handshake and the RPC client.
//!
//! The formats of the messages they carry are in `xcr-wire` (rules layer); they are re-exported
//! here under their old paths, so `xcr_net::p2p::P2pMessage` and `xcr_net::NodeRpcRequest` still
//! work.

pub mod dht;
pub mod handshake;
pub mod multi_transport;
pub mod rpc;
pub mod serverless_bootstrap;
pub mod transport;
pub mod wallet_peers;

mod release_probe;

pub use release_probe::release_probe;
// The hostile-input kit lives with the message formats in xcr-wire; its tests and these share it.
#[cfg(test)]
#[path = "../../xcr-wire/src/wire_test_kit.rs"]
#[allow(dead_code)] // xcr-net uses part of the kit; xcr-wire uses the rest.
mod wire_test_kit;

pub use xcr_wire::{
    ChannelTag, RelayReceipt, WIRE_MAGIC, WIRE_VERSION, WireFrame, p2p, rpc_family_guardian,
    rpc_key_rotation, rpc_node_update, rpc_vault_and_legacy,
};

pub use dht::{
    KademliaRoutingTable, NatDetector, NatTopology, PeerDescriptor, is_public_ip, network_range,
    varied_sample, xor_distance,
};
pub use handshake::{
    INBOUND_HANDSHAKE_TTL, InboundHandshakes, MAX_INBOUND_HANDSHAKES, MAX_INBOUND_HANDSHAKES_PER_IP,
};
pub use multi_transport::{
    LocalityBridgeCommit, MultiTransportPeerRecord, PartitionModeController,
    SettlementConnectivityMode, TransportLocator,
};
pub use p2p::{
    MAX_EPOCH_SEAL_SHARES, MAX_REQUESTED_POOL_SPENDS, MAX_SEAL_POOL_RELEASES, MAX_SEAL_POOL_SPENDS,
    MAX_SEAL_SHARES_WIRE_BYTES, MAX_SYNC_PAGE_BYTES, MAX_SYNC_PAGE_ITEMS, P2pHandshakePacket,
    P2pMessage, SealPoolListRef, SealPoolSpendList, SealReserves, SyncItem, hello_chain_id_hash,
    paginate_sync_items, seal_shares_wire_bytes,
};
pub use rpc::{
    AssetWireRecord, CancellableSendWireRecord, DeedWireRecord, EndorsementWireRecord,
    GroupPledgeWireRecord, HtlcWireRecord, LiquidityPoolWireRecord, NodeRpcRequest,
    NodeRpcResponse, OrderWireRecord, PayChanWireRecord, PersistentRpcChannel, PollWireRecord,
    PriceFeedWireRecord, STEALTH_OUTPUTS_PER_PAGE, StealthOutputRecord, StealthOutputRecordV2,
    fetch_all_stealth_outputs, rpc_call,
};
pub use rpc::{CONTRACT_SEAL_PATIENCE, contract_op_id};
pub use rpc::{
    MAX_CANCELLABLE_SENDS_REPLY, MAX_LIMITED_KEY_QUERY, MAX_MILESTONE_PLEDGE_LIST,
    MAX_PQ_NOTE_WIRE_BYTES, MAX_PQ_NULLIFIER_QUERY, MAX_PQ_POOL_TX_BYTES, PQ_POOL_NOTES_PER_PAGE,
    PQ_POOL_PAGE_BYTES, RETIRED_REQUEST_TAGS, RETIRED_RESPONSE_TAGS,
};
pub use rpc::{MAX_OFFLINE_ALLOWANCE_QUERY, OfflineAllowanceWire, OfflineClaimWire};
pub use rpc::{
    POOL_SPEND_FINAL, POOL_SPEND_FROZEN, POOL_SPEND_REFUSED, POOL_SPEND_SETTLED,
    POOL_SPEND_UNKNOWN, POOL_SPEND_VOTING,
};
pub use rpc_family_guardian::{
    FamilyPocketWire, GuardianKeyWire, GuardianRegistrationWire, LimitedKeyAdjustWire,
    LimitedKeySpendWire, MAX_FAMILY_POCKET_SPENDS,
};
pub use rpc_key_rotation::{EscapeKeyRegistrationWire, KeyRotationWire};
pub use rpc_node_update::{
    MAX_RELEASE_CHUNK_WIRE_BYTES, MAX_RELEASE_MANIFEST_WIRE_BYTES, MAX_RELEASE_MERKLE_PROOF_LEN,
    NodeUpdateStatusWire, SeedNodeReleaseChunkWire,
};
pub use rpc_vault_and_legacy::{
    FinalizedLegacyEntryWire, HeartbeatPingWire, LegacyCancelClaimWire, LegacyOwnerStatusWire,
    LegacySetPolicyWire, LegacyStatusQueryWire, MAX_FINALIZED_LEGACY_PAGE,
    MAX_FINALIZED_LEGACY_PAGE_BYTES, MAX_VAULT_OR_LEGACY_SIG_BYTES, MAX_VAULT_PENDING_WIRE,
    VaultCancelWire, VaultDepositWire, VaultInfoWire, VaultQueueWire,
};
pub use serverless_bootstrap::{
    HolePunchPlan, HolePunchRelay, KrpcDecodedResponse, LAN_RENDEZVOUS_MAGIC,
    LAN_RENDEZVOUS_MULTICAST_IPV4, LAN_RENDEZVOUS_PORT, LanRendezvousBeacon, LanRendezvousFrame,
    MainlineDhtNode, MainlineDhtNode6, PUBLIC_MAINLINE_DHT_ROUTERS, SECONDS_PER_UTC_DAY,
    active_rendezvous_info_hashes, decode_krpc_peers_and_nodes, discover_via_public_mainline_dht,
    encode_announce_peer, encode_find_node, encode_get_peers, encode_get_peers_response,
    encode_get_peers_response_v6, query_mainline_dht_endpoints, rendezvous_info_hash,
};
pub use transport::{
    QUIC_UDP_MAGIC, QuicPacket, UdpQuicEndpoint, canonical_peer_addr, wire_peer_addr,
};
pub use wallet_peers::{PeerBook, PeerSource, find_nearby_nodes};
