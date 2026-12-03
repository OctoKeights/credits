// SPDX-License-Identifier: Apache-2.0

//! Stage-1 **Encrypted P2P Mesh Wire Protocol (`P2pHandshakePacket`, `SyncItem` & `P2pMessage`)**.
//!
//! Carries Kademlia DHT peer exchange, STUN external address reflection, UDP hole-punching
//! rendezvous signals, continuous multi-epoch PoNC Share-DAG gossip, certified epoch seals,
//! 1-RTT distributed validator quorum votes, finality broadcasts, and **`<= 1,200-byte` MTU-safe
//! paged WAN state sync (`SyncChunkRequest` / `SyncChunkResponse`)** inside AEAD `SessionCipher`s.

use std::net::SocketAddr;

use xcr_consensus::{
    BITCOIN_HEADER_BYTES, InclusionProof, MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS,
    QuorumCertificate, SealCertificate, SealProposal, SealVote,
};
use xcr_crypto::{
    HYBRID_KEY_BUNDLE_BYTES, HandshakeAuth, HandshakeInit, HandshakeResp, HybridKeyBundle,
    PublicKey, STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES, SignatureScheme,
};
use xcr_ponc::{ComputeShare, WorkProof};
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState, Transaction, TransactionKind};

use crate::dht::{PeerDescriptor, decode_socket_addr, encode_socket_addr};

mod handshake;
mod message;
mod message_codec;
mod seal_limits;
mod sync_item;
mod wire;

pub use handshake::*;
pub use message::*;
pub use seal_limits::*;
pub use sync_item::*;
pub use wire::*;

#[cfg(test)]
mod tests;
