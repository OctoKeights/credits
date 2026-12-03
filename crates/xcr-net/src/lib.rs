//
// ==================================================================================================
// ==================================================================================================
// ===============================================++++===============================================
// ========================================++**************++========================================
// =================================++****************************++=================================
// ==============================+***********++++++++++++++***********+==============================
// ==============================+*****+++++*++++++++++++++*+++++*****+==============================
// ==============================+****++++*@@%*++++++++++*%@@*++++****+==============================
// ==============================+****+++++*@@%*++++++++*%@@*+++++****+==============================
// ==============================++++++***%@@@@@@@@@@@@@@@@@@@***++++++==============================
// ==============================++++++*******%@@#****#@@%*******++++++==============================
// ==============================++++++*****%@@@@@@@@@@@@@@%*****++++++==============================
// ===============================++++++********%@@##@@%*********+++++===============================
// ================================++++++********%@@@@%*********+++++================================
// =================================++++++********%@@%********++++++=================================
// ==================================++++++++******%%******++++++++==================================
// ====================================+++++++++********+++++++++====================================
// =======================================++++++++++++++++++++=======================================
// ==========================================++++++++++++++==========================================
// ===============================================++++===============================================
// ==================================================================================================
// ==================================================================================================
//
//                                SPDX-License-Identifier: Apache-2.0
//

#![forbid(unsafe_code)]
// `wire_table!` takes one step per message; the request table has over a hundred.
#![recursion_limit = "512"]
//! Low-latency wire framing (`XCR1`), QUIC-style multiplexed UDP socket transport (`XQ01`),
//! and cryptographic edge relay receipts.

pub mod dht;
pub mod handshake;
pub mod multi_transport;
pub mod p2p;
pub mod rpc;
pub mod rpc_family_guardian;
pub mod rpc_node_update;
pub mod rpc_vault_and_legacy;
pub mod serverless_bootstrap;
pub mod transport;
pub mod wallet_peers;
#[cfg(test)]
mod wire_test_kit;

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
    MAX_EPOCH_SEAL_SHARES, MAX_SEAL_SHARES_WIRE_BYTES, MAX_SYNC_PAGE_BYTES, MAX_SYNC_PAGE_ITEMS,
    P2pHandshakePacket, P2pMessage, SealReserves, SyncItem, hello_chain_id_hash,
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
    MAX_CANCELLABLE_SENDS_REPLY, MAX_LIMITED_KEY_QUERY, MAX_PQ_NOTE_WIRE_BYTES,
    MAX_PQ_NULLIFIER_QUERY, MAX_PQ_POOL_TX_BYTES, PQ_POOL_NOTES_PER_PAGE, PQ_POOL_PAGE_BYTES,
    RETIRED_REQUEST_TAGS, RETIRED_RESPONSE_TAGS,
};
pub use rpc::{MAX_OFFLINE_ALLOWANCE_QUERY, OfflineAllowanceWire, OfflineClaimWire};
pub use rpc_family_guardian::{
    FamilyPocketWire, GuardianKeyWire, GuardianRegistrationWire, LimitedKeyAdjustWire,
    LimitedKeySpendWire, MAX_FAMILY_POCKET_SPENDS,
};
pub use rpc_node_update::{
    MAX_RELEASE_CHUNK_WIRE_BYTES, MAX_RELEASE_MANIFEST_WIRE_BYTES, MAX_RELEASE_MERKLE_PROOF_LEN,
    NodeUpdateStatusWire, SeedNodeReleaseChunkWire,
};
pub use rpc_vault_and_legacy::{
    FinalizedLegacyEntryWire, HeartbeatPingWire, LegacyCancelClaimWire, LegacyOwnerStatusWire,
    LegacySetPolicyWire, MAX_FINALIZED_LEGACY_PAGE, MAX_FINALIZED_LEGACY_PAGE_BYTES,
    MAX_VAULT_OR_LEGACY_SIG_BYTES, MAX_VAULT_PENDING_WIRE, VaultCancelWire, VaultDepositWire,
    VaultInfoWire, VaultQueueWire,
};
pub use serverless_bootstrap::{
    HolePunchPlan, HolePunchRelay, KrpcDecodedResponse, LAN_RENDEZVOUS_MAGIC,
    LAN_RENDEZVOUS_MULTICAST_IPV4, LAN_RENDEZVOUS_PORT, LanRendezvousBeacon, LanRendezvousFrame,
    MainlineDhtNode, PUBLIC_MAINLINE_DHT_ROUTERS, SECONDS_PER_UTC_DAY,
    active_rendezvous_info_hashes, decode_krpc_peers_and_nodes, discover_via_public_mainline_dht,
    encode_announce_peer, encode_find_node, encode_get_peers, encode_get_peers_response,
    query_mainline_dht_endpoints, rendezvous_info_hash,
};
pub use transport::{
    MAX_RELIABLE_RETRIES, MAX_UNACKED_RELIABLE_PER_PEER, QUIC_UDP_MAGIC, QuicPacket,
    UdpQuicEndpoint,
};
pub use wallet_peers::{PeerBook, PeerSource, find_nearby_nodes};

use xcr_crypto::{domain_hash, sha256};
use xcr_types::{Address, EpochId, Hash32};

/// 4-byte wire protocol magic (`"XCR1"`).
pub const WIRE_MAGIC: [u8; 4] = *b"XCR1";

/// Protocol wire version.
pub const WIRE_VERSION: u8 = 1;

/// Multiplexed QUIC stream message categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelTag {
    ShareDagGossip = 1,
    FastPathRequest = 2,
    FastPathVote = 3,
    FinalityCertificate = 4,
    BftDagVertex = 5,
    ClientRpcRequest = 6,
    ClientRpcResponse = 7,
    P2pHandshake = 8,
    P2pEncryptedMesh = 9,
}

impl ChannelTag {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ShareDagGossip),
            2 => Some(Self::FastPathRequest),
            3 => Some(Self::FastPathVote),
            4 => Some(Self::FinalityCertificate),
            5 => Some(Self::BftDagVertex),
            6 => Some(Self::ClientRpcRequest),
            7 => Some(Self::ClientRpcResponse),
            8 => Some(Self::P2pHandshake),
            9 => Some(Self::P2pEncryptedMesh),
            _ => None,
        }
    }
}

/// Authenticated binary wire packet (`XCR1` + version + channel + length + payload + 8-byte checksum).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub channel: ChannelTag,
    pub payload: Vec<u8>,
}

impl WireFrame {
    pub fn encode_raw_into(channel: ChannelTag, payload: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.reserve(18 + payload.len());
        out.extend_from_slice(&WIRE_MAGIC);
        out.push(WIRE_VERSION);
        out.push(channel as u8);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        let tag = sha256(&out[start..]);
        out.extend_from_slice(&tag[..8]);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(18 + self.payload.len());
        Self::encode_raw_into(self.channel, &self.payload, &mut buf);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 18 || bytes[0..4] != WIRE_MAGIC || bytes[4] != WIRE_VERSION {
            return None;
        }
        let channel = ChannelTag::from_u8(bytes[5])?;
        let payload_len = u32::from_le_bytes(bytes[6..10].try_into().ok()?) as usize;
        if bytes.len() != 10 + payload_len + 8 {
            return None;
        }
        let body = &bytes[..10 + payload_len];
        let expected_tag = sha256(body);
        if bytes[10 + payload_len..] != expected_tag[..8] {
            return None;
        }
        Some(Self {
            channel,
            payload: bytes[10..10 + payload_len].to_vec(),
        })
    }
}

/// Cryptographic receipt crediting an edge node for low-latency packet relay during an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayReceipt {
    pub epoch: EpochId,
    pub relay_node: Address,
    pub relayed_packets: u32,
    pub receipt_root: Hash32,
}

impl RelayReceipt {
    pub fn new(epoch: EpochId, relay_node: Address, packet_hashes: &[Hash32]) -> Self {
        let mut raw = Vec::with_capacity(packet_hashes.len() * 32);
        for h in packet_hashes {
            raw.extend_from_slice(h.as_bytes());
        }
        let receipt_root = domain_hash(
            "XCR.NET.RELAY_RECEIPT.V1",
            &[&epoch.0.to_le_bytes(), relay_node.as_bytes(), &raw],
        );
        Self {
            epoch,
            relay_node,
            relayed_packets: packet_hashes.len() as u32,
            receipt_root,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_frame_roundtrip_and_corruption_detection() {
        let frame = WireFrame {
            channel: ChannelTag::FastPathRequest,
            payload: b"xcr-1rtt-payload".to_vec(),
        };
        let mut raw = frame.encode();
        assert_eq!(WireFrame::decode(&raw).unwrap(), frame);

        // Flip 1 bit in payload: checksum must reject!
        raw[12] ^= 0x01;
        assert!(WireFrame::decode(&raw).is_none());
    }
}
