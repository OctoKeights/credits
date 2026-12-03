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

/// Most bytes of sync items in one catch-up page. The transport fragments large messages, so
/// a page can be far bigger than one datagram: 48 KiB keeps it well under the transport's
/// 128 KiB limit, and an item bigger than this (a large contract record) gets a page of its own.
/// Pages used to be 900 bytes, one datagram each, so a million accounts took over a hundred
/// thousand round trips (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §4.2).
pub const MAX_SYNC_PAGE_BYTES: usize = 48 * 1024;
/// Most items in one page. The smallest item is 33 bytes, so a full page holds about 1,500.
pub const MAX_SYNC_PAGE_ITEMS: usize = 2_048;
/// Bytes a `SyncChunkResponse` adds around its items: tag, snapshot id, page, page count and
/// item count.
const SYNC_PAGE_HEADER_BYTES: usize = 1 + 8 + 4 + 4 + 4;

/// Unencrypted outer control packets carried on `ChannelTag::P2pHandshake`.
///
/// The four handshake flights (`xcr_crypto::aead`, handshake version 2) each have a tag of
/// their own. Tags `1` and `2` were the two flights of handshake version 1; they are retired
/// and never parsed, so a peer that still speaks version 1 gets no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pHandshakePacket {
    /// Flight 1: the initiator's network and fresh keys.
    Init(HandshakeInit),
    /// Flight 2: the responder's fresh key and ML-KEM ciphertext.
    Resp(HandshakeResp),
    /// Flight 3: the initiator's hybrid identity proof.
    InitiatorAuth(HandshakeAuth),
    /// Flight 4: the responder's hybrid identity proof.
    ResponderAuth(HandshakeAuth),
    /// Simultaneous outbound NAT pinhole opener sent prior to `Init`.
    HolePunchProbe { sender: Address },
}

impl P2pHandshakePacket {
    /// Tags of the version-1 handshake flights, which are never parsed or sent again.
    pub const RETIRED_TAGS: [u8; 2] = [1, 2];

    pub fn encode(&self) -> Vec<u8> {
        let (tag, raw) = match self {
            Self::HolePunchProbe { sender } => (3, sender.as_bytes().to_vec()),
            Self::Init(init) => (4, init.to_bytes()),
            Self::Resp(resp) => (5, resp.to_bytes()),
            Self::InitiatorAuth(auth) => (6, auth.to_bytes()),
            Self::ResponderAuth(auth) => (7, auth.to_bytes()),
        };
        let mut out = Vec::with_capacity(1 + raw.len());
        out.push(tag);
        out.extend_from_slice(&raw);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let body = &bytes[1..];
        match tag {
            3 if body.len() == 32 => Some(Self::HolePunchProbe {
                sender: Address::from_bytes(body.try_into().ok()?),
            }),
            4 => Some(Self::Init(HandshakeInit::from_bytes(body)?)),
            5 => Some(Self::Resp(HandshakeResp::from_bytes(body)?)),
            6 => Some(Self::InitiatorAuth(HandshakeAuth::from_bytes(body)?)),
            7 => Some(Self::ResponderAuth(HandshakeAuth::from_bytes(body)?)),
            _ => None,
        }
    }
}

/// Individual bounded state item (`<= 240 bytes` each) streamed across `<1,200B` WAN sync pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncItem {
    Header {
        active_epoch: EpochId,
        settled_epoch: EpochId,
        active_epoch_seed: Hash32,
        circulating_supply: Amount,
        total_burned: Amount,
        endurance_balance: Amount,
        unsettled_fee_bits: i64,
        /// The time of the seal that opened `active_epoch` (zero before the first seal).
        /// Payments certified in the epoch are dated by it.
        seal_time_unix: u64,
    },
    CommitteeMember {
        address: Address,
        public_key: PublicKey,
        weight: u64,
    },
    ActiveShare {
        share: ComputeShare,
        author_pubkey: PublicKey,
        reward_pubkey: PublicKey,
    },
    Pocket {
        address: Address,
        public_key: PublicKey,
        state: PocketState,
    },
    StealthUtxo {
        address: Address,
        amount: Amount,
    },
    SpentNullifier(Hash32),
    FinalizedTx(Hash32),
    /// A hybrid account's published key bundle (`docs/QUANTUM_READINESS.md` D4). About 2 KB, so it
    /// travels in a chunk of its own, fragmented by the transport.
    KeyBundle {
        address: Address,
        bundle: HybridKeyBundle,
    },
    /// A committee member's hybrid validator key bundle, so a catching-up peer can check votes.
    ValidatorKeyBundle(HybridKeyBundle),
    /// One contract-state WAL record (`xcr_storage::WalRecord::to_tagged_bytes`): vaults,
    /// HTLCs, payment channels, the shielded pool, liquidity pools, the order book and every other contract, exactly
    /// as WAL compaction writes them.
    ContractRecord(Vec<u8>),
    /// A validator's lifetime epoch-reward tally (`PersistentLedger::miner_balances`).
    MinerBalance {
        address: Address,
        amount: Amount,
    },
    /// Cryptographic proof of state root and cumulative PoNC work attached to a catch-up snapshot
    /// (`tag 15`), preventing unverified ledger overwrite.
    EpochProof {
        state_root: Hash32,
        cumulative_work: u128,
        seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    },
    /// An item from a newer release that this one doesn't recognise, kept as its raw bytes
    /// (tag first). A `critical` item holds state the importing node needs, so the node stops
    /// syncing and asks its operator to upgrade; any other is skipped.
    Unrecognized {
        critical: bool,
        body: Vec<u8>,
    },
}

/// Maximum distinct miner shares carried in one epoch seal (`512`, up from `64` so >64 active
/// miners in an epoch never stall epoch progression).
pub const MAX_EPOCH_SEAL_SHARES: usize = 512;

/// Bytes each item's frame adds in a sync page: flags (`u8`) and body length (`u32`).
const SYNC_ITEM_FRAME_BYTES: usize = 1 + 4;
/// Minimum wire size of a framed `SyncItem` (`flags: u8` + `len: u32` + `>= 1` body byte).
const MIN_FRAMED_SYNC_ITEM_BYTES: usize = SYNC_ITEM_FRAME_BYTES + 1;
/// Minimum wire size of `(ComputeShare, PublicKey, PublicKey)` (`125` min share + `33` + `33`).
const MIN_SHARE_TUPLE_WIRE_BYTES: usize = 191;
/// Minimum wire size of a `PeerDescriptor` (`32` address + `32` x25519 + `7` IPv4 socket).
const MIN_PEER_DESCRIPTOR_WIRE_BYTES: usize = 71;
/// Wire size of a `Hash32`.
const HASH32_WIRE_BYTES: usize = 32;
/// Frame flag: the item holds state an importing node can't do without.
const SYNC_ITEM_CRITICAL: u8 = 0x01;
/// Tags this release decodes. A frame starting with one of these that fails to decode is
/// corrupt, not new.
const KNOWN_SYNC_ITEM_TAGS: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15];

impl SyncItem {
    /// Whether an importing node must understand this item to have correct state. Every item
    /// this release defines is; a later release may add optional ones.
    pub fn is_critical(&self) -> bool {
        match self {
            Self::Unrecognized { critical, .. } => *critical,
            _ => true,
        }
    }

    /// Size of the item inside a sync page, frame included.
    pub fn framed_len(&self) -> usize {
        SYNC_ITEM_FRAME_BYTES + self.encoded_len()
    }

    /// Writes the item as a sync-page frame: `flags | len u32 | item`. The frame lets a
    /// release that doesn't know the item's tag step over it (`docs/UPGRADES.md`).
    pub fn encode_framed(&self, out: &mut Vec<u8>) {
        out.push(if self.is_critical() {
            SYNC_ITEM_CRITICAL
        } else {
            0
        });
        out.extend_from_slice(&(self.encoded_len() as u32).to_le_bytes());
        self.encode_into(out);
    }

    /// Reads one sync-page frame. An unknown tag becomes [`SyncItem::Unrecognized`]; a known
    /// tag that doesn't decode to exactly the frame's length is corrupt (`None`).
    pub fn decode_framed(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let flags = *bytes.get(*pos)?;
        *pos += 1;
        let len = take_u32(bytes, pos)? as usize;
        let body = bytes.get(*pos..pos.checked_add(len)?)?;
        *pos += len;
        let &tag = body.first()?;
        if !KNOWN_SYNC_ITEM_TAGS.contains(&tag) {
            return Some(Self::Unrecognized {
                critical: flags & SYNC_ITEM_CRITICAL != 0,
                body: body.to_vec(),
            });
        }
        let mut inner = 0usize;
        let item = Self::decode_from(body, &mut inner)?;
        (inner == body.len()).then_some(item)
    }
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.encode_into_unchecked(out);
        // Paging budgets rely on `encoded_len` being exact, so debug builds check it.
        debug_assert_eq!(
            out.len() - start,
            self.encoded_len(),
            "SyncItem::encoded_len is wrong for {self:?}"
        );
    }

    fn encode_into_unchecked(&self, out: &mut Vec<u8>) {
        match self {
            Self::Header {
                active_epoch,
                settled_epoch,
                active_epoch_seed,
                circulating_supply,
                total_burned,
                endurance_balance,
                unsettled_fee_bits,
                seal_time_unix,
            } => {
                out.push(1);
                out.extend_from_slice(&active_epoch.0.to_le_bytes());
                out.extend_from_slice(&settled_epoch.0.to_le_bytes());
                out.extend_from_slice(active_epoch_seed.as_bytes());
                out.extend_from_slice(&circulating_supply.bits().to_le_bytes());
                out.extend_from_slice(&total_burned.bits().to_le_bytes());
                out.extend_from_slice(&endurance_balance.bits().to_le_bytes());
                out.extend_from_slice(&unsettled_fee_bits.to_le_bytes());
                out.extend_from_slice(&seal_time_unix.to_le_bytes());
            }
            Self::CommitteeMember {
                address,
                public_key,
                weight,
            } => {
                out.push(2);
                out.extend_from_slice(address.as_bytes());
                encode_pubkey(public_key, out);
                out.extend_from_slice(&weight.to_le_bytes());
            }
            Self::ActiveShare {
                share,
                author_pubkey,
                reward_pubkey,
            } => {
                out.push(3);
                encode_share(share, out);
                encode_pubkey(author_pubkey, out);
                encode_pubkey(reward_pubkey, out);
            }
            Self::Pocket {
                address,
                public_key,
                state,
            } => {
                out.push(4);
                out.extend_from_slice(address.as_bytes());
                encode_pubkey(public_key, out);
                out.extend_from_slice(&state.balance.bits().to_le_bytes());
                out.extend_from_slice(&state.nonce.to_le_bytes());
                out.extend_from_slice(&state.daily_spent.bits().to_le_bytes());
                out.extend_from_slice(&state.daily_limit.bits().to_le_bytes());
                out.extend_from_slice(&state.current_day.to_le_bytes());
                // The spare commitment: one byte 0 while unset, or 1 and its 32 bytes.
                if state.aux_commitment == Hash32::ZERO {
                    out.push(0);
                } else {
                    out.push(1);
                    out.extend_from_slice(state.aux_commitment.as_bytes());
                }
            }
            Self::StealthUtxo { address, amount } => {
                out.push(5);
                out.extend_from_slice(address.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
            }
            Self::SpentNullifier(h) => {
                out.push(6);
                out.extend_from_slice(h.as_bytes());
            }
            Self::FinalizedTx(h) => {
                out.push(7);
                out.extend_from_slice(h.as_bytes());
            }
            Self::KeyBundle { address, bundle } => {
                out.push(8);
                out.extend_from_slice(address.as_bytes());
                out.extend_from_slice(&bundle.to_bytes());
            }
            Self::ValidatorKeyBundle(bundle) => {
                out.push(9);
                out.extend_from_slice(&bundle.to_bytes());
            }
            Self::ContractRecord(rec) => {
                out.push(13);
                out.extend_from_slice(&(rec.len() as u32).to_le_bytes());
                out.extend_from_slice(rec);
            }
            Self::MinerBalance { address, amount } => {
                out.push(14);
                out.extend_from_slice(address.as_bytes());
                out.extend_from_slice(&amount.bits().to_le_bytes());
            }
            Self::EpochProof {
                state_root,
                cumulative_work,
                seal_shares,
            } => {
                out.push(15);
                out.extend_from_slice(state_root.as_bytes());
                out.extend_from_slice(&cumulative_work.to_le_bytes());
                out.extend_from_slice(&(seal_shares.len() as u32).to_le_bytes());
                for (sh, val_pk, rew_pk) in seal_shares {
                    encode_share(sh, out);
                    encode_pubkey(val_pk, out);
                    encode_pubkey(rew_pk, out);
                }
            }
            Self::Unrecognized { body, .. } => out.extend_from_slice(body),
        }
    }

    #[inline]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Header { .. } => 1 + 8 + 8 + 32 + 8 + 8 + 8 + 8 + 8,
            Self::CommitteeMember { .. } => 1 + 32 + 33 + 8,
            Self::ActiveShare { share, .. } => 1 + share_encoded_len(share) + 33 + 33,
            Self::Pocket { state, .. } => {
                let aux = if state.aux_commitment == Hash32::ZERO {
                    1
                } else {
                    33
                };
                1 + 32 + 33 + 8 * 5 + aux
            }
            Self::StealthUtxo { .. } => 1 + 32 + 8,
            Self::SpentNullifier(_) | Self::FinalizedTx(_) => 1 + 32,
            Self::KeyBundle { .. } => 1 + 32 + HYBRID_KEY_BUNDLE_BYTES,
            Self::ValidatorKeyBundle(_) => 1 + HYBRID_KEY_BUNDLE_BYTES,
            Self::ContractRecord(rec) => 1 + 4 + rec.len(),
            Self::MinerBalance { .. } => 1 + 32 + 8,
            Self::EpochProof { seal_shares, .. } => {
                1 + 32
                    + 16
                    + 4
                    + seal_shares
                        .iter()
                        .map(|(sh, _, _)| share_encoded_len(sh) + 66)
                        .sum::<usize>()
            }
            Self::Unrecognized { body, .. } => body.len(),
        }
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let tag = *bytes.get(*pos)?;
        *pos += 1;
        match tag {
            1 => Some(Self::Header {
                active_epoch: EpochId(take_u64(bytes, pos)?),
                settled_epoch: EpochId(take_u64(bytes, pos)?),
                active_epoch_seed: Hash32::from_bytes(take32(bytes, pos)?),
                circulating_supply: Amount::from_bits(take_u64(bytes, pos)?),
                total_burned: Amount::from_bits(take_u64(bytes, pos)?),
                endurance_balance: Amount::from_bits(take_u64(bytes, pos)?),
                unsettled_fee_bits: take_u64(bytes, pos)? as i64,
                seal_time_unix: take_u64(bytes, pos)?,
            }),
            2 => Some(Self::CommitteeMember {
                address: Address::from_bytes(take32(bytes, pos)?),
                public_key: decode_pubkey(bytes, pos)?,
                weight: take_u64(bytes, pos)?,
            }),
            3 => Some(Self::ActiveShare {
                share: decode_share(bytes, pos)?,
                author_pubkey: decode_pubkey(bytes, pos)?,
                reward_pubkey: decode_pubkey(bytes, pos)?,
            }),
            4 => {
                let address = Address::from_bytes(take32(bytes, pos)?);
                let public_key = decode_pubkey(bytes, pos)?;
                let balance = Amount::from_bits(take_u64(bytes, pos)?);
                let nonce = take_u64(bytes, pos)?;
                let daily_spent = Amount::from_bits(take_u64(bytes, pos)?);
                let daily_limit = Amount::from_bits(take_u64(bytes, pos)?);
                let current_day = take_u64(bytes, pos)?;
                let flag = *bytes.get(*pos)?;
                *pos += 1;
                let aux_commitment = match flag {
                    0 => Hash32::ZERO,
                    1 => Some(Hash32::from_bytes(take32(bytes, pos)?))
                        .filter(|h| *h != Hash32::ZERO)?,
                    _ => return None,
                };
                Some(Self::Pocket {
                    address,
                    public_key,
                    state: PocketState {
                        balance,
                        nonce,
                        daily_spent,
                        daily_limit,
                        current_day,
                        aux_commitment,
                    },
                })
            }
            5 => Some(Self::StealthUtxo {
                address: Address::from_bytes(take32(bytes, pos)?),
                amount: Amount::from_bits(take_u64(bytes, pos)?),
            }),
            6 => Some(Self::SpentNullifier(Hash32::from_bytes(take32(
                bytes, pos,
            )?))),
            7 => Some(Self::FinalizedTx(Hash32::from_bytes(take32(bytes, pos)?))),
            8 => {
                let address = Address::from_bytes(take32(bytes, pos)?);
                let raw = bytes.get(*pos..*pos + HYBRID_KEY_BUNDLE_BYTES)?;
                *pos += HYBRID_KEY_BUNDLE_BYTES;
                Some(Self::KeyBundle {
                    address,
                    bundle: HybridKeyBundle::from_bytes(raw)?,
                })
            }
            9 => {
                let raw = bytes.get(*pos..*pos + HYBRID_KEY_BUNDLE_BYTES)?;
                *pos += HYBRID_KEY_BUNDLE_BYTES;
                Some(Self::ValidatorKeyBundle(HybridKeyBundle::from_bytes(raw)?))
            }
            13 => {
                let len = take_u32(bytes, pos)? as usize;
                if len == 0 || len > MAX_SYNC_CONTRACT_RECORD_BYTES {
                    return None;
                }
                let rec = bytes.get(*pos..pos.checked_add(len)?)?.to_vec();
                *pos += len;
                Some(Self::ContractRecord(rec))
            }
            14 => Some(Self::MinerBalance {
                address: Address::from_bytes(take32(bytes, pos)?),
                amount: Amount::from_bits(take_u64(bytes, pos)?),
            }),
            15 => {
                let state_root = Hash32::from_bytes(take32(bytes, pos)?);
                let w_bytes: [u8; 16] = bytes.get(*pos..*pos + 16)?.try_into().ok()?;
                *pos += 16;
                let cumulative_work = u128::from_le_bytes(w_bytes);
                let count = take_u32(bytes, pos)? as usize;
                let rem = bytes.get(*pos..)?;
                if count > MAX_EPOCH_SEAL_SHARES || count > rem.len() / MIN_SHARE_TUPLE_WIRE_BYTES {
                    return None;
                }
                let mut seal_shares =
                    Vec::with_capacity(count.min(rem.len() / MIN_SHARE_TUPLE_WIRE_BYTES));
                for _ in 0..count {
                    let sh = decode_share(bytes, pos)?;
                    let val_pk = decode_pubkey(bytes, pos)?;
                    let rew_pk = decode_pubkey(bytes, pos)?;
                    seal_shares.push((sh, val_pk, rew_pk));
                }
                Some(Self::EpochProof {
                    state_root,
                    cumulative_work,
                    seal_shares,
                })
            }
            _ => None,
        }
    }
}

/// Packs as many `SyncItem`s starting from `start_index` as fit inside `MAX_WAN_SYNC_CHUNK_BYTES`
/// (`900 B`), guaranteeing every encrypted UDP packet stays `< 1,200 bytes` over WAN/VPN routers.
/// Splits `items` into catch-up pages and returns where each page starts, followed by
/// `items.len()`, so page `p` is `items[starts[p]..starts[p + 1]]`. Every snapshot is split once,
/// so a joiner can ask for several pages at the same time.
pub fn paginate_sync_items(items: &[SyncItem]) -> Vec<u32> {
    let mut starts = vec![0u32];
    let mut used = SYNC_PAGE_HEADER_BYTES;
    let mut in_page = 0usize;
    for (i, item) in items.iter().enumerate() {
        let len = item.framed_len();
        if in_page > 0 && (used + len > MAX_SYNC_PAGE_BYTES || in_page >= MAX_SYNC_PAGE_ITEMS) {
            starts.push(i as u32);
            used = SYNC_PAGE_HEADER_BYTES;
            in_page = 0;
        }
        used += len;
        in_page += 1;
    }
    if !items.is_empty() {
        starts.push(items.len() as u32);
    }
    starts
}

/// Authenticated & encrypted peer-to-peer mesh messages carried inside `SessionCipher::seal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pMessage {
    DiscoverPing {
        target: Address,
    },
    DiscoverPong {
        observed_caller_addr: SocketAddr,
        closest_peers: Vec<PeerDescriptor>,
    },
    RequestHolePunch {
        target_peer: Address,
    },
    HolePunchRendezvous {
        peer: PeerDescriptor,
    },
    GossipShare {
        share: ComputeShare,
        author_pubkey: PublicKey,
        reward_pubkey: PublicKey,
    },
    QuorumVoteRequest {
        request_id: u64,
        tx: Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
    /// One validator's vote for `tx_id`: a signature over the root of the batch it signed at the
    /// time (`docs/QUANTUM_READINESS.md` D6) and the proof that `tx_id` is in that batch.
    QuorumVoteReply {
        request_id: u64,
        tx_id: Hash32,
        validator: Address,
        epoch: EpochId,
        proof: InclusionProof,
        vote_signature: Vec<u8>,
    },
    /// A finalized transaction with the quorum certificate that proves it. Peers verify the
    /// certificate before applying it.
    FinalityCommit {
        tx: Transaction,
        fee_worker: Amount,
        fee_burned: Amount,
        certificate: QuorumCertificate,
    },
    /// Asks for page `page` of catch-up snapshot `snapshot_id`. A `snapshot_id` of 0 asks
    /// for a new snapshot, starting at page 0.
    SyncChunkRequest {
        snapshot_id: u64,
        page: u32,
    },
    /// Page `page` of `total_pages` of snapshot `snapshot_id`. If the requested snapshot is
    /// gone, the peer answers with page 0 of a new one, and the joiner must start over.
    SyncChunkResponse {
        snapshot_id: u64,
        page: u32,
        total_pages: u32,
        items: Vec<SyncItem>,
    },
    CommitSummary {
        recent_tx_ids: Vec<Hash32>,
    },
    RequestCommits {
        missing_tx_ids: Vec<Hash32>,
    },
    RequestSenderCommits {
        sender: Address,
        from_nonce: u64,
    },
    /// Retired. A bare Bitcoin block hash proves nothing, so nodes never send this and ignore it
    /// when received; `Epoch 0` is unlocked only by [`Self::AnnounceGenesisProof`]. The tag stays
    /// reserved so it is never reused.
    AnnounceGenesisBeacon {
        btc_block_hash_hex: String,
        public_headline: String,
        timestamp_unix: u64,
    },
    GossipStealthOutput {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        /// ML-KEM-768 ciphertext of the hybrid stealth output.
        kem_ciphertext: Vec<u8>,
    },
    GossipStealthOutputV2 {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        encrypted_memo: Vec<u8>,
        kem_ciphertext: Vec<u8>,
    },
    /// A contract operation waiting to be put in order (`tag 45`): an encoded
    /// `NodeRpcRequest`. Nodes keep it and pass it on, and run it only when a certified seal
    /// lists it (`docs/CONSENSUS_PONC.md` §4.2), in the seal's order and at the seal's time.
    ContractOp {
        encoded_rpc: Vec<u8>,
    },
    /// Asks a peer for the contract operations with these ids (`tag 46`), for a node that holds
    /// a seal naming operations it has not received. The peer answers with one
    /// [`P2pMessage::ContractOp`] for each it holds.
    /// Asks for the certified payments that paid into these stealth outputs (`tag 47`). A node
    /// sends it when a seal reserves more of an output than the node holds, which means a
    /// payment into it has not reached the node yet; a peer answers with the
    /// [`Self::FinalityCommit`]s it still keeps.
    RequestStealthFunding {
        one_time_addresses: Vec<Address>,
    },
    RequestContractOps {
        ids: Vec<Hash32>,
    },
    /// A hybrid validator key bundle (`docs/QUANTUM_READINESS.md` §6.3). Peers need committee members'
    /// bundles to check their votes; a bundle determines its own address, so it can't be
    /// misattributed.
    ValidatorKeyBundle {
        bundle: HybridKeyBundle,
    },
    /// A published hybrid stealth address (short codes, `xcrsid1_`), spread to every node.
    GossipStealthAddress {
        meta_bytes: Vec<u8>,
    },
    /// Asks peers for a stealth address this node was asked about but doesn't have.
    RequestStealthAddress {
        id: Hash32,
    },
    /// A gossip message the receiver acknowledges, so the sender can send it again if it is
    /// lost. `payload` is an encoded `P2pMessage` (never another `ReliableGossip`).
    ReliableGossip {
        id: u64,
        payload: Vec<u8>,
    },
    /// Acknowledges `ReliableGossip` number `id` from this sender.
    GossipAck {
        id: u64,
    },
    /// Protocol version announcement (`docs/UPGRADES.md`), sent once per session by each side.
    /// Peers that never send one run a release from before it existed (protocol version 1), and
    /// nothing else they send is taken: a node only listens to peers on its own network and run.
    /// Later releases may append fields: decoders ignore bytes past the ones they know, so this
    /// message alone can grow without a wire break.
    Hello {
        /// `hello_chain_id_hash(chain_id, run)`: peers on another network, or another run of the
        /// practice network, are disconnected.
        chain_id_hash: Hash32,
        /// Protocol version in force at the sender's current epoch.
        protocol_version: u16,
        /// Highest protocol version the sender's release knows, active or scheduled.
        max_known_version: u16,
        /// The sender's build number (`xcr_types::BUILD_NUMBER`), for operator display.
        build_number: u64,
        /// Optional capabilities; none are defined yet.
        feature_bits: u64,
    },
    /// Bitcoin header chain that unlocks Mainnet `Epoch 0` (`tag 27`): the consecutive 80-byte
    /// headers from the block after the release's pinned checkpoint up to the sixth confirmation
    /// of the first block of 2027 (`xcr_consensus::btc_genesis`). On the wire: a `u16` header
    /// count ([`MIN_GENESIS_CHAIN_HEADERS`]`..=`[`MAX_GENESIS_CHAIN_HEADERS`]) and the headers.
    AnnounceGenesisProof {
        headers: Vec<[u8; 80]>,
    },
    /// Gossips a post-quantum signed `NodeReleaseManifest` (`tag 31`) across the mesh so nodes
    /// learn of new releases without polling GitHub or any central server.
    AnnounceNodeRelease {
        manifest_text: String,
    },
    /// Requests `32 KiB` binary chunk `chunk_index` of `target` for `build_number` from a peer
    /// (`tag 32`, BitTorrent-style P2P swarm distribution).
    RequestReleaseChunk {
        build_number: u64,
        target: String,
        chunk_index: u32,
    },
    /// Delivers `32 KiB` binary chunk `chunk_index` together with its Merkle authentication path
    /// (`tag 33`) so the receiver verifies the chunk immediately before saving or re-seeding it.
    ReleaseChunkData {
        build_number: u64,
        target: String,
        chunk_index: u32,
        total_chunks: u32,
        chunk_bytes: Vec<u8>,
        merkle_proof: Vec<Hash32>,
    },
    /// Sent by a Mainnet node still in genesis standby to ask a peer for its
    /// [`Self::AnnounceGenesisProof`] (`tag 34`, no body). A peer that has unlocked answers with
    /// its proof; one that has not stays silent.
    RequestGenesisProof,
    /// A committee member's nomination of the seal for the active epoch (`tag 40`), with the
    /// seal's contents: the time the epoch closes, the fees it settles, the shares it pays,
    /// the ids of the contract operations it runs, in the order they run, and what those
    /// operations are given to spend ([`SealReserves`]).
    /// `proposal.seal_id` commits to all five, and the committee votes on that id.
    SealProposal {
        proposal: SealProposal,
        time_unix: u64,
        settled_fees: Amount,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
        ops: Vec<Hash32>,
        reserves: SealReserves,
    },
    /// One committee member's prevote or precommit on a seal (`tag 41`).
    SealVote {
        vote: SealVote,
    },
    /// The committee's decision on an epoch's seal (`tag 42`): precommits from members holding a
    /// quorum of the committee's weight. A node applies a seal only with this.
    SealCommit {
        certificate: SealCertificate,
    },
    /// Asks a peer for the [`P2pMessage::SealProposal`] whose contents hash to `seal_id`
    /// (`tag 43`), for a node that holds the decision but not what was decided.
    RequestSeal {
        epoch: EpochId,
        seal_id: Hash32,
    },
    /// The seal of Epoch 0 (`tag 44`), the one epoch that has no elected committee to certify
    /// it. Refused for any other epoch. It settles no fees: they stay unsettled until Epoch 1's
    /// committee agrees on them.
    GenesisSeal {
        time_unix: u64,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    },
}

/// Most contract operations one seal may put in order. Operations a seal has no room for wait
/// for the next one.
pub const MAX_SEAL_OPS: usize = 256;

/// Most Pockets one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_POCKETS: usize = 192;
/// Most stealth outputs one seal may reserve for its operations.
pub const MAX_SEAL_RESERVED_STEALTH: usize = 64;
/// Most stealth outputs one [`P2pMessage::RequestStealthFunding`] may ask about.
pub const MAX_REQUESTED_STEALTH_FUNDING: usize = 64;

/// What a seal gives its contract operations to spend.
///
/// Instant payments are not ordered by seals: a payment is final when the committee certifies
/// it, and it reaches each node when it reaches it. So at the moment a seal's operations run,
/// two honest nodes may differ in which payments they have applied. An operation that took
/// money from a Pocket, or claimed a stealth output, would then find different amounts on
/// different nodes. A seal therefore says exactly what its operations start from:
///
/// - `pockets`: each Pocket the operations may take money from, with the number of payments the
///   Pocket has made. A node runs the seal only when the Pocket stands at exactly that number
///   on its own ledger, and the operations may lower the balance of no other Pocket.
/// - `stealth`: each stealth output the operations may claim, with the amount claimed from
///   it. A node runs the seal only when it holds at least that much in the output, and a claim
///   takes exactly that much.
///
/// Both lists are in address order and name an address once, so the same reserves always have
/// the same bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealReserves {
    pub pockets: Vec<(Address, u64)>,
    pub stealth: Vec<(Address, Amount)>,
}

impl SealReserves {
    pub fn is_empty(&self) -> bool {
        self.pockets.is_empty() && self.stealth.is_empty()
    }

    pub fn encoded_len(&self) -> usize {
        4 + self.pockets.len() * 40 + 4 + self.stealth.len() * 40
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.pockets.len() as u32).to_le_bytes());
        for (address, payments_made) in &self.pockets {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&payments_made.to_le_bytes());
        }
        out.extend_from_slice(&(self.stealth.len() as u32).to_le_bytes());
        for (address, amount) in &self.stealth {
            out.extend_from_slice(address.as_bytes());
            out.extend_from_slice(&amount.bits().to_le_bytes());
        }
    }

    /// Reads reserves, refusing lists that are too long, out of address order, or that name an
    /// address twice.
    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        fn list(bytes: &[u8], pos: &mut usize, max: usize) -> Option<Vec<(Address, u64)>> {
            let count = take_u32(bytes, pos)? as usize;
            if count > max || count > bytes.get(*pos..)?.len() / 40 {
                return None;
            }
            let mut out: Vec<(Address, u64)> = Vec::with_capacity(count);
            for _ in 0..count {
                let address = Address::from_bytes(take32(bytes, pos)?);
                let value = take_u64(bytes, pos)?;
                if out.last().is_some_and(|(last, _)| *last >= address) {
                    return None;
                }
                out.push((address, value));
            }
            Some(out)
        }
        let pockets = list(bytes, pos, MAX_SEAL_RESERVED_POCKETS)?;
        let stealth = list(bytes, pos, MAX_SEAL_RESERVED_STEALTH)?
            .into_iter()
            .map(|(address, bits)| (address, Amount::from_bits(bits)))
            .collect();
        Some(Self { pockets, stealth })
    }
}

/// Most contract operation ids one [`P2pMessage::RequestContractOps`] may ask for.
pub const MAX_REQUESTED_CONTRACT_OPS: usize = MAX_SEAL_OPS;

/// Most bytes the shares of one seal may take on the wire, so a seal proposal (shares,
/// operation ids, header and a quantum-safe proposer signature) always fits one transport
/// packet.
pub const MAX_SEAL_SHARES_WIRE_BYTES: usize = 100 * 1024;
const _: () = assert!(
    MAX_SEAL_SHARES_WIRE_BYTES
        + 4
        + MAX_SEAL_OPS * 32
        + 8
        + (MAX_SEAL_RESERVED_POCKETS + MAX_SEAL_RESERVED_STEALTH) * 40
        + 4 * 1024
        + xcr_consensus::MAX_SEAL_SIGNATURE_BYTES
        <= crate::transport::MAX_FRAGMENTED_PACKET_BYTES
);

/// The wire size of a seal's `shares`, as counted against [`MAX_SEAL_SHARES_WIRE_BYTES`].
pub fn seal_shares_wire_bytes(shares: &[(ComputeShare, PublicKey, PublicKey)]) -> usize {
    shares
        .iter()
        .map(|(sh, _, _)| share_encoded_len(sh) + 66)
        .sum()
}

/// The network commitment carried in [`P2pMessage::Hello`]: the chain id and which run of that
/// network the sender is on (`NetworkProfile::run`), so two runs of the practice network, which
/// share a chain id, never take each other's data.
pub fn hello_chain_id_hash(chain_id: &str, run: u32) -> Hash32 {
    xcr_crypto::domain_hash(
        "XCR.P2P.HELLO_NETWORK.V1",
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    )
}

impl P2pMessage {
    pub fn encoded_size_hint(&self) -> usize {
        match self {
            Self::DiscoverPing { .. } | Self::RequestHolePunch { .. } => 33,
            Self::DiscoverPong {
                observed_caller_addr,
                closest_peers,
            } => {
                1 + socket_addr_encoded_len(observed_caller_addr)
                    + 4
                    + closest_peers
                        .iter()
                        .map(|p| 64 + socket_addr_encoded_len(&p.socket_addr))
                        .sum::<usize>()
            }
            Self::HolePunchRendezvous { peer } => {
                1 + 64 + socket_addr_encoded_len(&peer.socket_addr)
            }
            Self::GossipShare { share, .. } => 1 + share_encoded_len(share) + 66,
            Self::QuorumVoteRequest {
                tx,
                bulletproof_672,
                ..
            } => 1 + 8 + fast_tx_encoded_len(tx) + 32 + 4 + bulletproof_672.len(),
            Self::QuorumVoteReply {
                proof,
                vote_signature,
                ..
            } => 1 + 8 + 32 + 32 + 8 + proof.encoded_len() + 4 + vote_signature.len(),
            Self::FinalityCommit {
                tx, certificate, ..
            } => 1 + fast_tx_encoded_len(tx) + 16 + certificate.encoded_len(),
            Self::SyncChunkRequest { .. } => 13,
            Self::SyncChunkResponse { items, .. } => {
                SYNC_PAGE_HEADER_BYTES + items.iter().map(SyncItem::framed_len).sum::<usize>()
            }
            Self::CommitSummary { recent_tx_ids } => 1 + 4 + recent_tx_ids.len() * 32,
            Self::RequestCommits { missing_tx_ids } => 1 + 4 + missing_tx_ids.len() * 32,
            Self::RequestSenderCommits { .. } => 1 + 32 + 8,
            Self::AnnounceGenesisBeacon {
                btc_block_hash_hex,
                public_headline,
                ..
            } => 1 + 4 + btc_block_hash_hex.len() + 4 + public_headline.len() + 8,
            Self::GossipStealthOutput { kem_ciphertext, .. } => {
                1 + 32 + 32 + 1 + 4 + kem_ciphertext.len()
            }
            Self::GossipStealthOutputV2 {
                encrypted_memo,
                kem_ciphertext,
                ..
            } => 1 + 32 + 32 + 1 + 4 + encrypted_memo.len() + 4 + kem_ciphertext.len(),
            Self::ContractOp { encoded_rpc } => 1 + 4 + encoded_rpc.len(),
            Self::RequestContractOps { ids } => 1 + 4 + ids.len() * 32,
            Self::ValidatorKeyBundle { .. } => 1 + HYBRID_KEY_BUNDLE_BYTES,
            Self::GossipStealthAddress { meta_bytes } => 1 + 4 + meta_bytes.len(),
            Self::RequestStealthAddress { .. } => 33,
            Self::ReliableGossip { payload, .. } => 1 + 8 + 4 + payload.len(),
            Self::GossipAck { .. } => 9,
            Self::Hello { .. } => 1 + 32 + 2 + 2 + 8 + 8,
            Self::AnnounceGenesisProof { headers } => 1 + btc_header_chain_encoded_len(headers),
            Self::AnnounceNodeRelease { manifest_text } => 1 + 4 + manifest_text.len(),
            Self::RequestReleaseChunk { target, .. } => 1 + 8 + 4 + target.len() + 4,
            Self::ReleaseChunkData {
                target,
                chunk_bytes,
                merkle_proof,
                ..
            } => {
                1 + 8
                    + 4
                    + target.len()
                    + 4
                    + 4
                    + 4
                    + chunk_bytes.len()
                    + 4
                    + merkle_proof.len() * 32
            }
            Self::RequestGenesisProof => 1,
            Self::SealProposal {
                proposal,
                shares,
                ops,
                reserves,
                ..
            } => {
                1 + proposal.encoded_len()
                    + 8
                    + 8
                    + 4
                    + seal_shares_wire_bytes(shares)
                    + 4
                    + ops.len() * 32
                    + reserves.encoded_len()
            }
            Self::RequestStealthFunding { one_time_addresses } => {
                1 + 4 + one_time_addresses.len() * 32
            }
            Self::SealVote { vote } => 1 + vote.encoded_len(),
            Self::SealCommit { certificate } => 1 + certificate.encoded_len(),
            Self::RequestSeal { .. } => 1 + 8 + 32,
            Self::GenesisSeal { shares, .. } => 1 + 8 + 8 + 4 + seal_shares_wire_bytes(shares),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let out = self.encode_unchecked();
        // Debug builds (and so every test run) check that the hand-written encoder and
        // decoder agree: anything the decoder accepts must come back unchanged
        // (`docs/CODE_EFFICIENCY_AND_QUALITY.md` §5.2). Deliberately invalid values, which
        // tests encode to check they are refused, are skipped.
        #[cfg(debug_assertions)]
        if let Some(back) = Self::decode(&out) {
            assert_eq!(&back, self, "P2pMessage encoder and decoder disagree");
        }
        out
    }

    fn encode_unchecked(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_size_hint());
        match self {
            Self::DiscoverPing { target } => {
                out.push(1);
                out.extend_from_slice(target.as_bytes());
            }
            Self::DiscoverPong {
                observed_caller_addr,
                closest_peers,
            } => {
                out.push(2);
                encode_socket_addr(observed_caller_addr, &mut out);
                out.extend_from_slice(&(closest_peers.len() as u32).to_le_bytes());
                for p in closest_peers {
                    p.encode_into(&mut out);
                }
            }
            Self::RequestHolePunch { target_peer } => {
                out.push(3);
                out.extend_from_slice(target_peer.as_bytes());
            }
            Self::HolePunchRendezvous { peer } => {
                out.push(4);
                peer.encode_into(&mut out);
            }
            Self::GossipShare {
                share,
                author_pubkey,
                reward_pubkey,
            } => {
                out.push(5);
                encode_share(share, &mut out);
                encode_pubkey(author_pubkey, &mut out);
                encode_pubkey(reward_pubkey, &mut out);
            }
            Self::QuorumVoteRequest {
                request_id,
                tx,
                value_commitment,
                bulletproof_672,
            } => {
                out.push(7);
                out.extend_from_slice(&request_id.to_le_bytes());
                encode_fast_tx(tx, &mut out);
                out.extend_from_slice(value_commitment);
                push_bytes(&mut out, bulletproof_672);
            }
            Self::QuorumVoteReply {
                request_id,
                tx_id,
                validator,
                epoch,
                proof,
                vote_signature,
            } => {
                out.push(8);
                out.extend_from_slice(&request_id.to_le_bytes());
                out.extend_from_slice(tx_id.as_bytes());
                out.extend_from_slice(validator.as_bytes());
                out.extend_from_slice(&epoch.0.to_le_bytes());
                proof.encode_into(&mut out);
                push_bytes(&mut out, vote_signature);
            }
            Self::FinalityCommit {
                tx,
                fee_worker,
                fee_burned,
                certificate,
            } => {
                out.push(9);
                encode_fast_tx(tx, &mut out);
                out.extend_from_slice(&fee_worker.bits().to_le_bytes());
                out.extend_from_slice(&fee_burned.bits().to_le_bytes());
                certificate.encode_into(&mut out);
            }
            Self::SyncChunkRequest { snapshot_id, page } => {
                out.push(10);
                out.extend_from_slice(&snapshot_id.to_le_bytes());
                out.extend_from_slice(&page.to_le_bytes());
            }
            Self::SyncChunkResponse {
                snapshot_id,
                page,
                total_pages,
                items,
            } => {
                out.push(11);
                out.extend_from_slice(&snapshot_id.to_le_bytes());
                out.extend_from_slice(&page.to_le_bytes());
                out.extend_from_slice(&total_pages.to_le_bytes());
                out.extend_from_slice(&(items.len() as u32).to_le_bytes());
                for item in items {
                    item.encode_framed(&mut out);
                }
            }
            Self::CommitSummary { recent_tx_ids } => {
                out.push(13);
                out.extend_from_slice(&(recent_tx_ids.len() as u32).to_le_bytes());
                for id in recent_tx_ids {
                    out.extend_from_slice(id.as_bytes());
                }
            }
            Self::RequestCommits { missing_tx_ids } => {
                out.push(14);
                out.extend_from_slice(&(missing_tx_ids.len() as u32).to_le_bytes());
                for id in missing_tx_ids {
                    out.extend_from_slice(id.as_bytes());
                }
            }
            Self::RequestSenderCommits { sender, from_nonce } => {
                out.push(15);
                out.extend_from_slice(sender.as_bytes());
                out.extend_from_slice(&from_nonce.to_le_bytes());
            }
            Self::AnnounceGenesisBeacon {
                btc_block_hash_hex,
                public_headline,
                timestamp_unix,
            } => {
                out.push(16);
                push_bytes(&mut out, btc_block_hash_hex.as_bytes());
                push_bytes(&mut out, public_headline.as_bytes());
                out.extend_from_slice(&timestamp_unix.to_le_bytes());
            }
            Self::GossipStealthOutput {
                one_time_address,
                ephemeral_pub,
                view_tag,
                kem_ciphertext,
            } => {
                out.push(17);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(&mut out, kem_ciphertext);
            }
            Self::GossipStealthOutputV2 {
                one_time_address,
                ephemeral_pub,
                view_tag,
                encrypted_memo,
                kem_ciphertext,
            } => {
                out.push(19);
                out.extend_from_slice(one_time_address.as_bytes());
                out.extend_from_slice(ephemeral_pub);
                out.push(*view_tag);
                push_bytes(&mut out, encrypted_memo);
                push_bytes(&mut out, kem_ciphertext);
            }
            Self::ContractOp { encoded_rpc } => {
                out.push(45);
                push_bytes(&mut out, encoded_rpc);
            }
            Self::RequestContractOps { ids } => {
                out.push(46);
                encode_op_ids(ids, &mut out);
            }
            Self::ValidatorKeyBundle { bundle } => {
                out.push(21);
                out.extend_from_slice(&bundle.to_bytes());
            }
            Self::GossipStealthAddress { meta_bytes } => {
                out.push(22);
                push_bytes(&mut out, meta_bytes);
            }
            Self::RequestStealthAddress { id } => {
                out.push(23);
                out.extend_from_slice(id.as_bytes());
            }
            Self::ReliableGossip { id, payload } => {
                out.push(24);
                out.extend_from_slice(&id.to_le_bytes());
                push_bytes(&mut out, payload);
            }
            Self::GossipAck { id } => {
                out.push(25);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Self::Hello {
                chain_id_hash,
                protocol_version,
                max_known_version,
                build_number,
                feature_bits,
            } => {
                out.push(26);
                out.extend_from_slice(chain_id_hash.as_bytes());
                out.extend_from_slice(&protocol_version.to_le_bytes());
                out.extend_from_slice(&max_known_version.to_le_bytes());
                out.extend_from_slice(&build_number.to_le_bytes());
                out.extend_from_slice(&feature_bits.to_le_bytes());
            }
            Self::AnnounceGenesisProof { headers } => {
                out.push(27);
                encode_btc_header_chain(headers, &mut out);
            }
            Self::AnnounceNodeRelease { manifest_text } => {
                out.push(31);
                push_bytes(&mut out, manifest_text.as_bytes());
            }
            Self::RequestReleaseChunk {
                build_number,
                target,
                chunk_index,
            } => {
                out.push(32);
                out.extend_from_slice(&build_number.to_le_bytes());
                push_bytes(&mut out, target.as_bytes());
                out.extend_from_slice(&chunk_index.to_le_bytes());
            }
            Self::ReleaseChunkData {
                build_number,
                target,
                chunk_index,
                total_chunks,
                chunk_bytes,
                merkle_proof,
            } => {
                out.push(33);
                out.extend_from_slice(&build_number.to_le_bytes());
                push_bytes(&mut out, target.as_bytes());
                out.extend_from_slice(&chunk_index.to_le_bytes());
                out.extend_from_slice(&total_chunks.to_le_bytes());
                push_bytes(&mut out, chunk_bytes);
                out.extend_from_slice(&(merkle_proof.len() as u32).to_le_bytes());
                for h in merkle_proof {
                    out.extend_from_slice(h.as_bytes());
                }
            }
            Self::RequestGenesisProof => out.push(34),
            Self::SealProposal {
                proposal,
                time_unix,
                settled_fees,
                shares,
                ops,
                reserves,
            } => {
                out.push(40);
                proposal.encode_into(&mut out);
                encode_seal_contents(*time_unix, *settled_fees, shares, &mut out);
                encode_op_ids(ops, &mut out);
                reserves.encode_into(&mut out);
            }
            Self::RequestStealthFunding { one_time_addresses } => {
                out.push(47);
                out.extend_from_slice(&(one_time_addresses.len() as u32).to_le_bytes());
                for address in one_time_addresses {
                    out.extend_from_slice(address.as_bytes());
                }
            }
            Self::SealVote { vote } => {
                out.push(41);
                vote.encode_into(&mut out);
            }
            Self::SealCommit { certificate } => {
                out.push(42);
                certificate.encode_into(&mut out);
            }
            Self::RequestSeal { epoch, seal_id } => {
                out.push(43);
                out.extend_from_slice(&epoch.0.to_le_bytes());
                out.extend_from_slice(seal_id.as_bytes());
            }
            Self::GenesisSeal { time_unix, shares } => {
                out.push(44);
                encode_seal_contents(*time_unix, Amount::ZERO, shares, &mut out);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &tag = bytes.first()?;
        let mut pos = 1usize;
        let msg = match tag {
            1 => Self::DiscoverPing {
                target: Address::from_bytes(take32(bytes, &mut pos)?),
            },
            2 => {
                let observed_caller_addr = decode_socket_addr(bytes, &mut pos)?;
                let count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if count > rem.len() / MIN_PEER_DESCRIPTOR_WIRE_BYTES {
                    return None;
                }
                let mut closest_peers = Vec::with_capacity(
                    count
                        .min(64)
                        .min(rem.len() / MIN_PEER_DESCRIPTOR_WIRE_BYTES),
                );
                for _ in 0..count {
                    closest_peers.push(PeerDescriptor::decode_from(bytes, &mut pos)?);
                }
                Self::DiscoverPong {
                    observed_caller_addr,
                    closest_peers,
                }
            }
            3 => Self::RequestHolePunch {
                target_peer: Address::from_bytes(take32(bytes, &mut pos)?),
            },
            4 => Self::HolePunchRendezvous {
                peer: PeerDescriptor::decode_from(bytes, &mut pos)?,
            },
            5 => {
                let share = decode_share(bytes, &mut pos)?;
                let author_pubkey = decode_pubkey(bytes, &mut pos)?;
                let reward_pubkey = decode_pubkey(bytes, &mut pos)?;
                Self::GossipShare {
                    share,
                    author_pubkey,
                    reward_pubkey,
                }
            }
            7 => {
                let request_id = take_u64(bytes, &mut pos)?;
                let tx = decode_fast_tx(bytes, &mut pos)?;
                let value_commitment = take32(bytes, &mut pos)?;
                let bulletproof_672 = take_bytes(bytes, &mut pos)?;
                Self::QuorumVoteRequest {
                    request_id,
                    tx,
                    value_commitment,
                    bulletproof_672,
                }
            }
            8 => {
                let request_id = take_u64(bytes, &mut pos)?;
                let tx_id = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let validator = Address::from_bytes(take32(bytes, &mut pos)?);
                let epoch = EpochId(take_u64(bytes, &mut pos)?);
                let proof = InclusionProof::decode_from(bytes, &mut pos)?;
                let vote_signature = take_bytes(bytes, &mut pos)?;
                Self::QuorumVoteReply {
                    request_id,
                    tx_id,
                    validator,
                    epoch,
                    proof,
                    vote_signature,
                }
            }
            9 => {
                let tx = decode_fast_tx(bytes, &mut pos)?;
                let fee_worker = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let fee_burned = Amount::from_bits(take_u64(bytes, &mut pos)?);
                let certificate = QuorumCertificate::decode_from(bytes, &mut pos)?;
                Self::FinalityCommit {
                    tx,
                    fee_worker,
                    fee_burned,
                    certificate,
                }
            }
            10 => Self::SyncChunkRequest {
                snapshot_id: take_u64(bytes, &mut pos)?,
                page: take_u32(bytes, &mut pos)?,
            },
            11 => {
                let snapshot_id = take_u64(bytes, &mut pos)?;
                let page = take_u32(bytes, &mut pos)?;
                let total_pages = take_u32(bytes, &mut pos)?;
                let item_count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if item_count > MAX_SYNC_PAGE_ITEMS
                    || page >= total_pages
                    || item_count > rem.len() / MIN_FRAMED_SYNC_ITEM_BYTES
                {
                    return None;
                }
                let mut items =
                    Vec::with_capacity(item_count.min(rem.len() / MIN_FRAMED_SYNC_ITEM_BYTES));
                for _ in 0..item_count {
                    items.push(SyncItem::decode_framed(bytes, &mut pos)?);
                }
                Self::SyncChunkResponse {
                    snapshot_id,
                    page,
                    total_pages,
                    items,
                }
            }
            13 => {
                let count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if count > 64 || count > rem.len() / HASH32_WIRE_BYTES {
                    return None;
                }
                let mut recent_tx_ids =
                    Vec::with_capacity(count.min(rem.len() / HASH32_WIRE_BYTES));
                for _ in 0..count {
                    recent_tx_ids.push(Hash32::from_bytes(take32(bytes, &mut pos)?));
                }
                Self::CommitSummary { recent_tx_ids }
            }
            14 => {
                let count = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if count > 64 || count > rem.len() / HASH32_WIRE_BYTES {
                    return None;
                }
                let mut missing_tx_ids =
                    Vec::with_capacity(count.min(rem.len() / HASH32_WIRE_BYTES));
                for _ in 0..count {
                    missing_tx_ids.push(Hash32::from_bytes(take32(bytes, &mut pos)?));
                }
                Self::RequestCommits { missing_tx_ids }
            }
            15 => {
                let sender = Address::from_bytes(take32(bytes, &mut pos)?);
                let from_nonce = take_u64(bytes, &mut pos)?;
                Self::RequestSenderCommits { sender, from_nonce }
            }
            16 => {
                let b_hex = String::from_utf8(take_bytes(bytes, &mut pos)?).ok()?;
                let headline = String::from_utf8(take_bytes(bytes, &mut pos)?).ok()?;
                let timestamp_unix = take_u64(bytes, &mut pos)?;
                if b_hex.len() > 256 || headline.len() > 512 {
                    return None;
                }
                Self::AnnounceGenesisBeacon {
                    btc_block_hash_hex: b_hex,
                    public_headline: headline,
                    timestamp_unix,
                }
            }
            17 => {
                let one_time_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let ephemeral_pub = take32(bytes, &mut pos)?;
                let view_tag = *bytes.get(pos)?;
                pos += 1;
                let kem_ciphertext = take_stealth_kem_ciphertext(bytes, &mut pos)?;
                Self::GossipStealthOutput {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    kem_ciphertext,
                }
            }
            19 => {
                let one_time_address = Address::from_bytes(take32(bytes, &mut pos)?);
                let ephemeral_pub = take32(bytes, &mut pos)?;
                let view_tag = *bytes.get(pos)?;
                pos += 1;
                let encrypted_memo = take_bytes(bytes, &mut pos)?;
                if encrypted_memo.len() > 80 {
                    return None;
                }
                let kem_ciphertext = take_stealth_kem_ciphertext(bytes, &mut pos)?;
                Self::GossipStealthOutputV2 {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    encrypted_memo,
                    kem_ciphertext,
                }
            }
            22 => {
                let meta_bytes = take_bytes(bytes, &mut pos)?;
                if meta_bytes.len() != STEALTH_META_ADDRESS_BYTES {
                    return None;
                }
                Self::GossipStealthAddress { meta_bytes }
            }
            23 => Self::RequestStealthAddress {
                id: Hash32::from_bytes(take32(bytes, &mut pos)?),
            },
            24 => {
                let id = take_u64(bytes, &mut pos)?;
                let payload = take_bytes(bytes, &mut pos)?;
                if payload.is_empty() || payload[0] == 24 || payload[0] == 25 {
                    return None;
                }
                Self::ReliableGossip { id, payload }
            }
            25 => Self::GossipAck {
                id: take_u64(bytes, &mut pos)?,
            },
            26 => {
                let chain_id_hash = Hash32::from_bytes(take32(bytes, &mut pos)?);
                let mut take_u16 = || -> Option<u16> {
                    let b = bytes.get(pos..pos + 2)?;
                    pos += 2;
                    Some(u16::from_le_bytes([b[0], b[1]]))
                };
                let protocol_version = take_u16()?;
                let max_known_version = take_u16()?;
                let build_number = take_u64(bytes, &mut pos)?;
                let feature_bits = take_u64(bytes, &mut pos)?;
                // Fields a later release appends are ignored (see `P2pMessage::Hello`).
                pos = bytes.len();
                Self::Hello {
                    chain_id_hash,
                    protocol_version,
                    max_known_version,
                    build_number,
                    feature_bits,
                }
            }
            21 => {
                let raw = bytes.get(pos..pos + HYBRID_KEY_BUNDLE_BYTES)?;
                pos += HYBRID_KEY_BUNDLE_BYTES;
                Self::ValidatorKeyBundle {
                    bundle: HybridKeyBundle::from_bytes(raw)?,
                }
            }
            27 => Self::AnnounceGenesisProof {
                headers: decode_btc_header_chain(bytes, &mut pos)?,
            },
            31 => {
                let raw = take_bytes(bytes, &mut pos)?;
                if raw.is_empty()
                    || raw.len() > crate::rpc_node_update::MAX_RELEASE_MANIFEST_WIRE_BYTES
                {
                    return None;
                }
                let manifest_text = String::from_utf8(raw).ok()?;
                Self::AnnounceNodeRelease { manifest_text }
            }
            32 => {
                let build_number = take_u64(bytes, &mut pos)?;
                let t_raw = take_bytes(bytes, &mut pos)?;
                if t_raw.is_empty() || t_raw.len() > 32 {
                    return None;
                }
                let target = String::from_utf8(t_raw).ok()?;
                let chunk_index = take_u32(bytes, &mut pos)?;
                Self::RequestReleaseChunk {
                    build_number,
                    target,
                    chunk_index,
                }
            }
            33 => {
                let build_number = take_u64(bytes, &mut pos)?;
                let t_raw = take_bytes(bytes, &mut pos)?;
                if t_raw.is_empty() || t_raw.len() > 32 {
                    return None;
                }
                let target = String::from_utf8(t_raw).ok()?;
                let chunk_index = take_u32(bytes, &mut pos)?;
                let total_chunks = take_u32(bytes, &mut pos)?;
                if total_chunks == 0 || chunk_index >= total_chunks {
                    return None;
                }
                let chunk_bytes = take_bytes(bytes, &mut pos)?;
                if chunk_bytes.is_empty()
                    || chunk_bytes.len() > crate::rpc_node_update::MAX_RELEASE_CHUNK_WIRE_BYTES
                {
                    return None;
                }
                let proof_len = take_u32(bytes, &mut pos)? as usize;
                let rem = bytes.get(pos..)?;
                if proof_len > crate::rpc_node_update::MAX_RELEASE_MERKLE_PROOF_LEN
                    || proof_len > rem.len() / HASH32_WIRE_BYTES
                {
                    return None;
                }
                let mut merkle_proof =
                    Vec::with_capacity(proof_len.min(rem.len() / HASH32_WIRE_BYTES));
                for _ in 0..proof_len {
                    merkle_proof.push(Hash32::from_bytes(take32(bytes, &mut pos)?));
                }
                Self::ReleaseChunkData {
                    build_number,
                    target,
                    chunk_index,
                    total_chunks,
                    chunk_bytes,
                    merkle_proof,
                }
            }
            34 => Self::RequestGenesisProof,
            40 => {
                let proposal = SealProposal::decode_from(bytes, &mut pos)?;
                let (time_unix, settled_fees, shares) = decode_seal_contents(bytes, &mut pos)?;
                let ops = decode_op_ids(bytes, &mut pos, MAX_SEAL_OPS)?;
                let reserves = SealReserves::decode_from(bytes, &mut pos)?;
                Self::SealProposal {
                    proposal,
                    time_unix,
                    settled_fees,
                    shares,
                    ops,
                    reserves,
                }
            }
            47 => {
                let one_time_addresses: Vec<Address> =
                    decode_op_ids(bytes, &mut pos, MAX_REQUESTED_STEALTH_FUNDING)?
                        .into_iter()
                        .map(|id| Address::from_bytes(id.0))
                        .collect();
                if one_time_addresses.is_empty() {
                    return None;
                }
                Self::RequestStealthFunding { one_time_addresses }
            }
            41 => Self::SealVote {
                vote: SealVote::decode_from(bytes, &mut pos)?,
            },
            42 => Self::SealCommit {
                certificate: SealCertificate::decode_from(bytes, &mut pos)?,
            },
            43 => Self::RequestSeal {
                epoch: EpochId(take_u64(bytes, &mut pos)?),
                seal_id: Hash32::from_bytes(take32(bytes, &mut pos)?),
            },
            44 => {
                let (time_unix, settled_fees, shares) = decode_seal_contents(bytes, &mut pos)?;
                if !settled_fees.is_zero() {
                    return None;
                }
                Self::GenesisSeal { time_unix, shares }
            }
            45 => {
                let encoded_rpc = take_bytes(bytes, &mut pos)?;
                // Room for a hybrid-signed contract operation (up to 5.4 KB of signature) or a
                // quantum-safe pool transaction (about 55 KB).
                if encoded_rpc.is_empty() || encoded_rpc.len() > MAX_GOSSIPED_CONTRACT_RPC_BYTES {
                    return None;
                }
                Self::ContractOp { encoded_rpc }
            }
            46 => {
                let ids = decode_op_ids(bytes, &mut pos, MAX_REQUESTED_CONTRACT_OPS)?;
                if ids.is_empty() {
                    return None;
                }
                Self::RequestContractOps { ids }
            }
            // Tags 12 (`EpochSeal`) and 28 (`CertifiedEpochSeal`) are retired: a seal that
            // carries no committee decision is not a message this network has. Tags 20
            // (`GossipContractRpc`), 29 (`ContractVoteRequest`) and 30
            // (`CertifiedContractCommit`) are retired too: they made a node run a contract
            // operation when the message reached it, in whatever order and at whatever time
            // that was. An operation now runs only where a certified seal lists it. Tags 6
            // (`GossipPocketUpsert`) and 18 (`GossipStealthClaim`) are retired for the same
            // reason: they created or credited a Pocket on arrival. Both are contract
            // operations now (`ContractOp`).
            _ => return None,
        };
        if pos == bytes.len() { Some(msg) } else { None }
    }
}

/// Wire size of a Bitcoin header chain: a `u16` count and 80 bytes per header.
pub(crate) fn btc_header_chain_encoded_len(headers: &[[u8; 80]]) -> usize {
    2 + headers.len() * BITCOIN_HEADER_BYTES
}

/// Writes a Bitcoin header chain as a `u16` little-endian count followed by the headers. Shared
/// by P2P `AnnounceGenesisProof` (`tag 27`) and RPC `UnlockGenesisWithHeaders` (`tag 190`).
pub(crate) fn encode_btc_header_chain(headers: &[[u8; 80]], out: &mut Vec<u8>) {
    out.extend_from_slice(&(headers.len().min(usize::from(u16::MAX)) as u16).to_le_bytes());
    for hdr in headers.iter().take(usize::from(u16::MAX)) {
        out.extend_from_slice(hdr);
    }
}

/// Reads a Bitcoin header chain written by [`encode_btc_header_chain`]. `None` when the count is
/// outside [`MIN_GENESIS_CHAIN_HEADERS`]`..=`[`MAX_GENESIS_CHAIN_HEADERS`] or the bytes that
/// follow are fewer than the count claims; nothing is allocated before both checks pass. The
/// old two-header form (160 bytes, no count) never decodes.
pub(crate) fn decode_btc_header_chain(bytes: &[u8], pos: &mut usize) -> Option<Vec<[u8; 80]>> {
    let raw = bytes.get(*pos..pos.checked_add(2)?)?;
    let count = usize::from(u16::from_le_bytes([raw[0], raw[1]]));
    if !(MIN_GENESIS_CHAIN_HEADERS..=MAX_GENESIS_CHAIN_HEADERS).contains(&count) {
        return None;
    }
    let start = *pos + 2;
    let body = bytes.get(start..start.checked_add(count * BITCOIN_HEADER_BYTES)?)?;
    let (headers, _) = body.as_chunks::<80>();
    *pos = start + body.len();
    Some(headers.to_vec())
}

#[inline]
const fn socket_addr_encoded_len(addr: &SocketAddr) -> usize {
    match addr {
        SocketAddr::V4(_) => 7,
        SocketAddr::V6(_) => 19,
    }
}

#[inline]
const fn work_encoded_len(share: &ComputeShare) -> usize {
    // A reward address (work tags 6 and 7) follows the work. `EdgeRelay` and earn-only work
    // can't carry one.
    let reward = if share.reward.is_some() { 32 } else { 0 };
    match share.work {
        WorkProof::CpuVm { .. } => 1 + 8 + 32 + reward,
        WorkProof::RecursiveZkState { .. } => 1 + 4 + 8 + 32 + 32 + reward,
        WorkProof::EdgeRelay { .. } => 1 + 4 + 32,
        WorkProof::EarnOnlyCpu { .. } => 1 + 8 + 32,
    }
}

#[inline]
fn share_encoded_len(share: &ComputeShare) -> usize {
    32 + 8 + 32 + 4 + share.parents.len() * 32 + 8 + 4 + work_encoded_len(share)
}

#[inline]
fn fast_tx_encoded_len(tx: &Transaction) -> usize {
    let has_null = matches!(
        &tx.kind,
        TransactionKind::FastTransfer {
            innocence_nullifier: Some(_),
            ..
        }
    );
    32 * 4 + 1 + 8 * 3 + 1 + if has_null { 32 } else { 0 } + 4 + tx.signature_bytes.len()
}

/// `time (8) ‖ settled fees (8) ‖ share count (4) ‖ shares`, each share followed by its
/// author's key and its reward key.
fn encode_seal_contents(
    time_unix: u64,
    settled_fees: Amount,
    shares: &[(ComputeShare, PublicKey, PublicKey)],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(&time_unix.to_le_bytes());
    out.extend_from_slice(&settled_fees.bits().to_le_bytes());
    out.extend_from_slice(&(shares.len() as u32).to_le_bytes());
    for (sh, val_pk, rew_pk) in shares {
        encode_share(sh, out);
        encode_pubkey(val_pk, out);
        encode_pubkey(rew_pk, out);
    }
}

/// `count (4) ‖ ids`, 32 bytes each.
fn encode_op_ids(ids: &[Hash32], out: &mut Vec<u8>) {
    out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    for id in ids {
        out.extend_from_slice(id.as_bytes());
    }
}

/// At most `max` ids, none of them twice: a seal runs an operation once.
fn decode_op_ids(bytes: &[u8], pos: &mut usize, max: usize) -> Option<Vec<Hash32>> {
    let count = take_u32(bytes, pos)? as usize;
    if count > max || count > bytes.get(*pos..)?.len() / 32 {
        return None;
    }
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let id = Hash32::from_bytes(take32(bytes, pos)?);
        if ids.contains(&id) {
            return None;
        }
        ids.push(id);
    }
    Some(ids)
}

#[allow(clippy::type_complexity)]
fn decode_seal_contents(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<(u64, Amount, Vec<(ComputeShare, PublicKey, PublicKey)>)> {
    let time_unix = take_u64(bytes, pos)?;
    let settled_fees = Amount::from_bits(take_u64(bytes, pos)?);
    let sh_count = take_u32(bytes, pos)? as usize;
    let rem = bytes.get(*pos..)?;
    if sh_count > MAX_EPOCH_SEAL_SHARES || sh_count > rem.len() / MIN_SHARE_TUPLE_WIRE_BYTES {
        return None;
    }
    let start = *pos;
    let mut shares = Vec::with_capacity(sh_count);
    for _ in 0..sh_count {
        let sh = decode_share(bytes, pos)?;
        let val_pk = decode_pubkey(bytes, pos)?;
        let rew_pk = decode_pubkey(bytes, pos)?;
        shares.push((sh, val_pk, rew_pk));
    }
    (*pos - start <= MAX_SEAL_SHARES_WIRE_BYTES).then_some((time_unix, settled_fees, shares))
}

fn encode_pubkey(pk: &PublicKey, out: &mut Vec<u8>) {
    out.push(pk.scheme as u8);
    out.extend_from_slice(pk.merkle_root.as_bytes());
}

fn decode_pubkey(bytes: &[u8], pos: &mut usize) -> Option<PublicKey> {
    let scheme = SignatureScheme::from_u8(*bytes.get(*pos)?)?;
    *pos += 1;
    let merkle_root = Hash32::from_bytes(take32(bytes, pos)?);
    Some(PublicKey {
        scheme,
        merkle_root,
    })
}

fn encode_share(share: &ComputeShare, out: &mut Vec<u8>) {
    out.extend_from_slice(share.id.as_bytes());
    out.extend_from_slice(&share.epoch.0.to_le_bytes());
    out.extend_from_slice(share.author.as_bytes());
    out.extend_from_slice(&(share.parents.len() as u32).to_le_bytes());
    for p in &share.parents {
        out.extend_from_slice(p.as_bytes());
    }
    out.extend_from_slice(&share.verified_weight.to_le_bytes());
    out.extend_from_slice(&share.signal_bits.to_le_bytes());
    match &share.work {
        // Work committing to a reward address has tags of its own (6 and 7), followed by it.
        WorkProof::CpuVm { nonce, digest } => {
            out.push(if share.reward.is_some() { 6 } else { 1 });
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        WorkProof::RecursiveZkState {
            verified_tx_count,
            zk_nonce,
            state_root,
            proof_digest,
        } => {
            out.push(if share.reward.is_some() { 7 } else { 4 });
            out.extend_from_slice(&verified_tx_count.to_le_bytes());
            out.extend_from_slice(&zk_nonce.to_le_bytes());
            out.extend_from_slice(state_root.as_bytes());
            out.extend_from_slice(proof_digest.as_bytes());
            if let Some(reward) = &share.reward {
                out.extend_from_slice(reward.as_bytes());
            }
        }
        // Relay work can't commit to a reward address, so a relay share naming one is refused by
        // every validator and never gossiped; it has no wire form.
        WorkProof::EdgeRelay {
            relayed_packets,
            receipt_root,
        } => {
            out.push(3);
            out.extend_from_slice(&relayed_packets.to_le_bytes());
            out.extend_from_slice(receipt_root.as_bytes());
        }
        WorkProof::EarnOnlyCpu { nonce, digest } => {
            out.push(5);
            out.extend_from_slice(&nonce.to_le_bytes());
            out.extend_from_slice(digest.as_bytes());
        }
    }
}

fn decode_share(bytes: &[u8], pos: &mut usize) -> Option<ComputeShare> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let epoch = EpochId(take_u64(bytes, pos)?);
    let author = Address::from_bytes(take32(bytes, pos)?);
    let p_count = take_u32(bytes, pos)? as usize;
    let rem = bytes.get(*pos..)?;
    if p_count > rem.len() / HASH32_WIRE_BYTES {
        return None;
    }
    let mut parents = Vec::with_capacity(p_count.min(32).min(rem.len() / HASH32_WIRE_BYTES));
    for _ in 0..p_count {
        parents.push(Hash32::from_bytes(take32(bytes, pos)?));
    }
    let verified_weight = take_u64(bytes, pos)?;
    let signal_bits = take_u32(bytes, pos)?;
    let w_tag = *bytes.get(*pos)?;
    *pos += 1;
    let mut reward = None;
    let work = match w_tag {
        1 => WorkProof::CpuVm {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        2 => WorkProof::RecursiveZkState {
            verified_tx_count: take_u32(bytes, pos)?,
            zk_nonce: 0,
            state_root: Hash32::from_bytes(take32(bytes, pos)?),
            proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        3 => WorkProof::EdgeRelay {
            relayed_packets: take_u32(bytes, pos)?,
            receipt_root: Hash32::from_bytes(take32(bytes, pos)?),
        },
        4 => WorkProof::RecursiveZkState {
            verified_tx_count: take_u32(bytes, pos)?,
            zk_nonce: take_u64(bytes, pos)?,
            state_root: Hash32::from_bytes(take32(bytes, pos)?),
            proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        5 => WorkProof::EarnOnlyCpu {
            nonce: take_u64(bytes, pos)?,
            digest: Hash32::from_bytes(take32(bytes, pos)?),
        },
        // Work that commits to a reward address (`ComputeShare::reward`): tag 1's or tag 4's
        // fields, then the address.
        6 => {
            let work = WorkProof::CpuVm {
                nonce: take_u64(bytes, pos)?,
                digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        7 => {
            let work = WorkProof::RecursiveZkState {
                verified_tx_count: take_u32(bytes, pos)?,
                zk_nonce: take_u64(bytes, pos)?,
                state_root: Hash32::from_bytes(take32(bytes, pos)?),
                proof_digest: Hash32::from_bytes(take32(bytes, pos)?),
            };
            reward = Some(Address::from_bytes(take32(bytes, pos)?));
            work
        }
        _ => return None,
    };
    Some(ComputeShare {
        id,
        epoch,
        author,
        parents,
        work,
        verified_weight,
        signal_bits,
        reward,
    })
}

fn encode_fast_tx(tx: &Transaction, out: &mut Vec<u8>) {
    let TransactionKind::FastTransfer {
        from,
        to_stealth,
        stealth_view_tag,
        amount,
        fee,
        nonce,
        commitment,
        innocence_nullifier,
    } = &tx.kind
    else {
        panic!("P2P FastTransfer codec expects FastTransfer variant");
    };
    out.extend_from_slice(tx.id.as_bytes());
    out.extend_from_slice(from.as_bytes());
    out.extend_from_slice(to_stealth.as_bytes());
    out.push(*stealth_view_tag);
    out.extend_from_slice(&amount.bits().to_le_bytes());
    out.extend_from_slice(&fee.bits().to_le_bytes());
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(commitment.as_bytes());
    match innocence_nullifier {
        Some(n) => {
            out.push(1);
            out.extend_from_slice(n.as_bytes());
        }
        None => out.push(0),
    }
    push_bytes(out, &tx.signature_bytes);
}

fn decode_fast_tx(bytes: &[u8], pos: &mut usize) -> Option<Transaction> {
    let id = Hash32::from_bytes(take32(bytes, pos)?);
    let from = Address::from_bytes(take32(bytes, pos)?);
    let to_stealth = Address::from_bytes(take32(bytes, pos)?);
    let stealth_view_tag = *bytes.get(*pos)?;
    *pos += 1;
    let amount = Amount::from_bits(take_u64(bytes, pos)?);
    let fee = Amount::from_bits(take_u64(bytes, pos)?);
    let nonce = take_u64(bytes, pos)?;
    let commitment = Hash32::from_bytes(take32(bytes, pos)?);
    let has_null = *bytes.get(*pos)?;
    *pos += 1;
    let innocence_nullifier = if has_null == 1 {
        Some(Hash32::from_bytes(take32(bytes, pos)?))
    } else if has_null == 0 {
        None
    } else {
        return None;
    };
    let signature_bytes = take_bytes(bytes, pos)?;
    Some(Transaction {
        id,
        kind: TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        },
        signature_bytes,
    })
}

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn take32(bytes: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let end = pos.checked_add(32)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    s.try_into().ok()
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let s = bytes.get(*pos..end)?;
    *pos = end;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

/// Largest contract record in a sync item (a compaction chunk of 16 pool notes is about
/// 28 KB; 1,024 pool roots are 32 KB).
pub const MAX_SYNC_CONTRACT_RECORD_BYTES: usize = 96 * 1024;

/// Largest contract RPC a peer gossips (a pool transaction plus its RPC framing).
pub const MAX_GOSSIPED_CONTRACT_RPC_BYTES: usize = crate::rpc::MAX_PQ_POOL_TX_BYTES + 1024;

fn take_bytes(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = take_u32(bytes, pos)? as usize;
    let end = pos.checked_add(len)?;
    let s = bytes.get(*pos..end)?.to_vec();
    *pos = end;
    Some(s)
}

/// A stealth output's ML-KEM-768 ciphertext: exactly `STEALTH_KEM_CT_BYTES`.
fn take_stealth_kem_ciphertext(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    take_bytes(bytes, pos).filter(|ct| ct.len() == STEALTH_KEM_CT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::Keypair;

    #[test]
    fn earn_only_shares_round_trip_in_gossip() {
        let phone = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
        let share = ComputeShare {
            id: Hash32::from_bytes([1; 32]),
            epoch: EpochId(42),
            author: phone.address(),
            parents: Vec::new(),
            work: WorkProof::EarnOnlyCpu {
                nonce: 77,
                digest: Hash32::from_bytes([2; 32]),
            },
            verified_weight: 31_000,
            signal_bits: 0,
            reward: None,
        };
        let msg = P2pMessage::GossipShare {
            share,
            author_pubkey: phone.public_key(),
            reward_pubkey: phone.public_key(),
        };
        let bytes = msg.encode();
        assert_eq!(bytes.len(), msg.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&bytes), Some(msg));
    }

    #[test]
    fn seal_agreement_messages_round_trip_and_stay_within_one_packet() {
        let mut validator =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x61; 32]);
        let signature = validator.sign(b"any message").to_bytes();
        let validator = validator;
        let share = |i: u32| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            ComputeShare {
                id: Hash32::from_bytes(id),
                epoch: EpochId(9),
                author: validator.address(),
                parents: Vec::new(),
                work: WorkProof::CpuVm {
                    nonce: u64::from(i),
                    digest: Hash32::from_bytes([3; 32]),
                },
                verified_weight: 31_000,
                signal_bits: 0,
                reward: Some(validator.address()),
            }
        };
        let shares: Vec<_> = (0..3)
            .map(|i| (share(i), validator.public_key(), validator.public_key()))
            .collect();
        let seal_id = Hash32::from_bytes([7; 32]);
        let proposal = SealProposal {
            epoch: EpochId(9),
            round: 2,
            valid_round: Some(1),
            seal_id,
            proposer: validator.address(),
            signature: signature.clone(),
        };
        let vote = SealVote {
            epoch: EpochId(9),
            round: 2,
            kind: xcr_consensus::SealVoteKind::Precommit,
            seal_id: Some(seal_id),
            validator: validator.address(),
            signature: signature.clone(),
        };
        let certificate = SealCertificate {
            epoch: EpochId(9),
            round: 2,
            seal_id,
            precommits: vec![xcr_consensus::SealPrecommit {
                validator: validator.address(),
                signature: signature.clone(),
            }],
        };
        for msg in [
            P2pMessage::SealProposal {
                proposal: proposal.clone(),
                time_unix: 1_800_000_000,
                settled_fees: Amount::from_bits(55),
                shares: shares.clone(),
                ops: vec![Hash32([3u8; 32]), Hash32([4u8; 32])],
                reserves: SealReserves {
                    pockets: vec![
                        (Address::from_bytes([1u8; 32]), 7),
                        (Address::from_bytes([2u8; 32]), 0),
                    ],
                    stealth: vec![(Address::from_bytes([5u8; 32]), Amount::from_bits(900))],
                },
            },
            P2pMessage::RequestStealthFunding {
                one_time_addresses: vec![Address::from_bytes([6u8; 32])],
            },
            P2pMessage::ContractOp {
                encoded_rpc: vec![9u8; 40],
            },
            P2pMessage::RequestContractOps {
                ids: vec![Hash32([3u8; 32])],
            },
            P2pMessage::SealVote { vote },
            P2pMessage::SealCommit {
                certificate: certificate.clone(),
            },
            P2pMessage::RequestSeal {
                epoch: EpochId(9),
                seal_id,
            },
            P2pMessage::GenesisSeal {
                time_unix: 1_800_000_000,
                shares: shares.clone(),
            },
        ] {
            let bytes = msg.encode();
            assert_eq!(bytes.len(), msg.encoded_size_hint());
            assert_eq!(P2pMessage::decode(&bytes), Some(msg));
            // No prefix of a message is itself a message.
            assert!(P2pMessage::decode(&bytes[..bytes.len() - 1]).is_none());
        }

        // The largest proposal (a full share budget and a hybrid signature) and the largest
        // certificate (every one of 21 members, all hybrid) each fit one transport packet.
        let per_share = seal_shares_wire_bytes(&shares[..1]);
        let full: Vec<_> = (0..(MAX_SEAL_SHARES_WIRE_BYTES / per_share).min(MAX_EPOCH_SEAL_SHARES))
            .map(|i| {
                (
                    share(i as u32),
                    validator.public_key(),
                    validator.public_key(),
                )
            })
            .collect();
        // Addresses in rising order.
        let order_key = |i: u32| {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&i.to_be_bytes());
            key
        };
        let biggest = P2pMessage::SealProposal {
            proposal,
            time_unix: 1,
            settled_fees: Amount::ZERO,
            shares: full,
            ops: (0..MAX_SEAL_OPS as u32)
                .map(|i| xcr_crypto::domain_hash("test.op", &[&i.to_le_bytes()]))
                .collect(),
            reserves: SealReserves {
                pockets: (0..MAX_SEAL_RESERVED_POCKETS as u32)
                    .map(|i| (Address::from_bytes(order_key(i)), u64::from(i)))
                    .collect(),
                stealth: (0..MAX_SEAL_RESERVED_STEALTH as u32)
                    .map(|i| (Address::from_bytes(order_key(i)), Amount::from_bits(1)))
                    .collect(),
            },
        };
        assert!(biggest.encode().len() <= crate::transport::MAX_FRAGMENTED_PACKET_BYTES);
        assert_eq!(P2pMessage::decode(&biggest.encode()), Some(biggest));
        // Reserves name an address once and in address order, so they have one encoding.
        for pockets in [
            vec![
                (Address::from_bytes([2u8; 32]), 0),
                (Address::from_bytes([1u8; 32]), 0),
            ],
            vec![
                (Address::from_bytes([1u8; 32]), 0),
                (Address::from_bytes([1u8; 32]), 1),
            ],
        ] {
            let mut bytes = Vec::new();
            SealReserves {
                pockets,
                stealth: Vec::new(),
            }
            .encode_into(&mut bytes);
            assert_eq!(SealReserves::decode_from(&bytes, &mut 0), None);
        }
        // A seal names an operation once, and at most `MAX_SEAL_OPS` of them.
        let mut twice = Vec::new();
        encode_op_ids(&[Hash32([1u8; 32]), Hash32([1u8; 32])], &mut twice);
        assert_eq!(decode_op_ids(&twice, &mut 0, MAX_SEAL_OPS), None);
        let mut too_many = Vec::new();
        encode_op_ids(&vec![Hash32::ZERO; MAX_SEAL_OPS + 1], &mut too_many);
        assert_eq!(decode_op_ids(&too_many, &mut 0, MAX_SEAL_OPS), None);
        let everyone = P2pMessage::SealCommit {
            certificate: SealCertificate {
                precommits: vec![
                    certificate.precommits[0].clone();
                    xcr_consensus::MAX_COMMITTEE_MEMBERS
                ],
                ..certificate
            },
        };
        let bytes = everyone.encode();
        assert!(bytes.len() <= crate::transport::MAX_FRAGMENTED_PACKET_BYTES);
        assert_eq!(P2pMessage::decode(&bytes), Some(everyone));
    }

    #[test]
    fn a_seal_with_more_shares_than_the_budget_is_refused() {
        let author = Keypair::from_seed(SignatureScheme::Ed25519, [0x62; 32]);
        let share = |i: u32| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            ComputeShare {
                id: Hash32::from_bytes(id),
                epoch: EpochId(0),
                author: author.address(),
                // Parents make a share bigger without making the list longer.
                parents: vec![Hash32::from_bytes([9; 32]); 8],
                work: WorkProof::CpuVm {
                    nonce: u64::from(i),
                    digest: Hash32::from_bytes([3; 32]),
                },
                verified_weight: 1,
                signal_bits: 0,
                reward: None,
            }
        };
        let one = [(share(0), author.public_key(), author.public_key())];
        let per_share = seal_shares_wire_bytes(&one);
        let count = MAX_SEAL_SHARES_WIRE_BYTES / per_share + 1;
        assert!(count <= MAX_EPOCH_SEAL_SHARES);
        let shares: Vec<_> = (0..count as u32)
            .map(|i| (share(i), author.public_key(), author.public_key()))
            .collect();
        let over = P2pMessage::GenesisSeal {
            time_unix: 1,
            shares: shares.clone(),
        };
        assert!(P2pMessage::decode(&over.encode_unchecked()).is_none());
        let within = P2pMessage::GenesisSeal {
            time_unix: 1,
            shares: shares[..count - 1].to_vec(),
        };
        assert_eq!(P2pMessage::decode(&within.encode()), Some(within));
    }

    #[test]
    fn hello_round_trips_and_ignores_fields_a_later_release_appends() {
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash("xcr-testnet-beta-2027", 2),
            protocol_version: 1,
            max_known_version: 2,
            build_number: 119,
            feature_bits: 0,
        };
        let bytes = hello.encode();
        assert_eq!(bytes.len(), hello.encoded_size_hint());
        assert_eq!(P2pMessage::decode(&bytes), Some(hello.clone()));
        // A later release appends fields: this release still reads the ones it knows.
        let mut extended = bytes.clone();
        extended.extend_from_slice(&[0xee; 12]);
        assert_eq!(P2pMessage::decode(&extended), Some(hello));
        // Truncated: refused.
        assert_eq!(P2pMessage::decode(&bytes[..bytes.len() - 1]), None);
        assert_ne!(
            hello_chain_id_hash("xcr-mainnet-2027", 1),
            hello_chain_id_hash("xcr-testnet-beta-2027", 1)
        );
        // Two runs of one network are different networks.
        assert_ne!(
            hello_chain_id_hash("xcr-testnet-beta-2027", 1),
            hello_chain_id_hash("xcr-testnet-beta-2027", 2)
        );
    }

    /// Shares that commit to a reward address travel under work tags 6 and 7 and come back with
    /// the same address; shares that don't keep tags 1 and 4. A release without tags 6 and 7
    /// refuses the message (unknown work tag) rather than reading it as an unbound share.
    #[test]
    fn reward_bound_shares_round_trip_under_their_own_work_tags() {
        let seed = Hash32::from_bytes([0x3c; 32]);
        let cfg = xcr_ponc::PoncVmConfig::devnet_profile();
        let miner = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x31; 32]);
        let wallet = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x32; 32]);
        let cpu = |reward| {
            ComputeShare::mine_cpu_share(
                EpochId(2),
                &seed,
                miner.address(),
                reward,
                vec![],
                0,
                3,
                &cfg,
            )
        };
        let zk = |reward| {
            ComputeShare::new_zk_prover_share(
                EpochId(2),
                &seed,
                miner.address(),
                reward,
                vec![],
                4,
                Hash32::from_bytes([0x3d; 32]),
            )
        };
        let bound = Some(wallet.address());
        for (share, tag) in [
            (cpu(None), 1),
            (cpu(bound), 6),
            (zk(None), 4),
            (zk(bound), 7),
        ] {
            let msg = P2pMessage::GossipShare {
                share: share.clone(),
                author_pubkey: miner.public_key(),
                reward_pubkey: wallet.public_key(),
            };
            let bytes = msg.encode();
            assert_eq!(bytes.len(), msg.encoded_size_hint());
            assert_eq!(P2pMessage::decode(&bytes), Some(msg));
            // The work tag sits right after the share's fixed fields and signal bits.
            let tag_at = 1 + 32 + 8 + 32 + 4 + 8 + 4;
            assert_eq!(bytes[tag_at], tag);
        }
        // Relabelling a bound share's work tag as unbound leaves the address unread: refused.
        let msg = P2pMessage::GossipShare {
            share: cpu(bound),
            author_pubkey: miner.public_key(),
            reward_pubkey: wallet.public_key(),
        };
        let mut bytes = msg.encode();
        bytes[1 + 32 + 8 + 32 + 4 + 8 + 4] = 1;
        assert_eq!(P2pMessage::decode(&bytes), None);
    }

    /// What a release from before `Hello` does with one: its decoder has no tag 26, so the
    /// message is dropped like any unknown tag and the session carries on.
    #[test]
    fn unknown_message_tags_are_dropped_not_fatal() {
        let mut bytes = P2pMessage::GossipAck { id: 1 }.encode();
        bytes[0] = 200;
        assert_eq!(P2pMessage::decode(&bytes), None);
    }

    #[test]
    fn sync_pages_respect_the_budget_and_reassemble_exactly() {
        let mut items = Vec::with_capacity(3_001);
        items.push(SyncItem::Header {
            active_epoch: EpochId(5),
            settled_epoch: EpochId(4),
            active_epoch_seed: Hash32::from_bytes([0xaa; 32]),
            circulating_supply: Amount::from_credits(500).unwrap(),
            total_burned: Amount::from_bits(1_500),
            endurance_balance: Amount::from_bits(1_500),
            unsettled_fee_bits: 0,
            seal_time_unix: 1_800_000_000,
        });
        for i in 0u32..3_000 {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&i.to_le_bytes());
            let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, seed);
            items.push(SyncItem::Pocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: PocketState::new(
                    Amount::from_credits(25).unwrap(),
                    Amount::from_credits(50).unwrap(),
                ),
            });
        }

        let starts = paginate_sync_items(&items);
        let total_pages = (starts.len() - 1) as u32;
        assert!(total_pages >= 5, "3,000 accounts span several pages");
        let mut reassembled = Vec::new();
        for page in 0..total_pages {
            let range = starts[page as usize] as usize..starts[page as usize + 1] as usize;
            let msg = P2pMessage::SyncChunkResponse {
                snapshot_id: 7,
                page,
                total_pages,
                items: items[range].to_vec(),
            };
            let encoded = msg.encode();
            assert!(
                encoded.len() <= MAX_SYNC_PAGE_BYTES,
                "{} bytes",
                encoded.len()
            );
            let Some(P2pMessage::SyncChunkResponse {
                items: page_items, ..
            }) = P2pMessage::decode(&encoded)
            else {
                panic!("expected SyncChunkResponse");
            };
            reassembled.extend(page_items);
        }
        assert_eq!(reassembled, items);
        assert_eq!(paginate_sync_items(&[]), vec![0]);

        // A page claiming to be past the end, or holding too many items, is refused.
        let bad = P2pMessage::SyncChunkResponse {
            snapshot_id: 7,
            page: 3,
            total_pages: 3,
            items: Vec::new(),
        };
        assert_eq!(P2pMessage::decode(&bad.encode()), None);
    }

    /// A page holding items from a newer release: known items still decode, an unknown optional
    /// item is kept as `Unrecognized` (the node skips it), an unknown critical one is flagged so
    /// the node can stop and ask for an upgrade, and a corrupt known item still fails the page.
    /// A Pocket's spare commitment travels in catch-up sync: one byte while unset, 33 when
    /// set, and a set slot of all zeros (a second way to say "unset") is refused.
    #[test]
    fn a_pocket_sync_item_carries_its_spare_commitment() {
        let kp = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x51; 32]);
        let mut state = PocketState::new(
            Amount::from_credits(25).unwrap(),
            Amount::from_credits(50).unwrap(),
        );
        let frame = |state: &PocketState| {
            let mut out = Vec::new();
            SyncItem::Pocket {
                address: kp.address(),
                public_key: kp.public_key(),
                state: state.clone(),
            }
            .encode_framed(&mut out);
            out
        };
        let unset = frame(&state);
        state.aux_commitment = Hash32::from_bytes([0xC3; 32]);
        let set = frame(&state);
        assert_eq!(set.len(), unset.len() + 32);
        for (bytes, want) in [(&unset, Hash32::ZERO), (&set, state.aux_commitment)] {
            let mut pos = 0;
            let Some(SyncItem::Pocket { state: got, .. }) =
                SyncItem::decode_framed(bytes, &mut pos)
            else {
                panic!("a Pocket item must decode");
            };
            assert_eq!(pos, bytes.len());
            assert_eq!(got.aux_commitment, want);
        }
        let mut zeroed = set.clone();
        let n = zeroed.len();
        zeroed[n - 32..].fill(0);
        assert!(SyncItem::decode_framed(&zeroed, &mut 0).is_none());
        let mut bad_flag = unset.clone();
        *bad_flag.last_mut().unwrap() = 2;
        assert!(SyncItem::decode_framed(&bad_flag, &mut 0).is_none());
    }

    #[test]
    fn sync_pages_step_over_items_from_a_newer_release() {
        let known = SyncItem::FinalizedTx(Hash32::from_bytes([7; 32]));
        let optional = SyncItem::Unrecognized {
            critical: false,
            body: vec![200, 1, 2, 3],
        };
        let critical = SyncItem::Unrecognized {
            critical: true,
            body: vec![201, 9, 9],
        };
        let msg = P2pMessage::SyncChunkResponse {
            snapshot_id: 1,
            page: 0,
            total_pages: 1,
            items: vec![
                known.clone(),
                optional.clone(),
                critical.clone(),
                known.clone(),
            ],
        };
        let bytes = msg.encode();
        assert_eq!(bytes.len(), msg.encoded_size_hint());
        let Some(P2pMessage::SyncChunkResponse { items, .. }) = P2pMessage::decode(&bytes) else {
            panic!("a page with unknown items must still decode");
        };
        assert_eq!(
            items,
            vec![known.clone(), optional, critical, known.clone()]
        );
        assert!(items[2].is_critical() && !items[1].is_critical());

        // A known tag whose body is cut short is corruption, not a newer item.
        let mut framed = Vec::new();
        known.encode_framed(&mut framed);
        let cut = framed.len() - 1;
        framed.truncate(cut);
        framed[1..5].copy_from_slice(&((cut - 5) as u32).to_le_bytes());
        assert_eq!(SyncItem::decode_framed(&framed, &mut 0), None);
    }

    #[test]
    fn oversized_items_get_a_page_of_their_own() {
        let items = vec![
            SyncItem::FinalizedTx(Hash32::from_bytes([1; 32])),
            SyncItem::ContractRecord(vec![5; MAX_SYNC_PAGE_BYTES + 1_000]),
            SyncItem::FinalizedTx(Hash32::from_bytes([2; 32])),
        ];
        assert_eq!(paginate_sync_items(&items), vec![0, 1, 2, 3]);
    }

    #[test]
    fn key_bundle_sync_items_travel_alone_and_round_trip() {
        use xcr_crypto::Keypair;
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x3c; 32]);
        let bundle = kp.hybrid_key_bundle().unwrap().clone();
        let items = vec![
            SyncItem::FinalizedTx(Hash32::from_bytes([1; 32])),
            SyncItem::KeyBundle {
                address: kp.address(),
                bundle: bundle.clone(),
            },
            SyncItem::FinalizedTx(Hash32::from_bytes([2; 32])),
        ];
        assert_eq!(items[1].encoded_len(), 1 + 32 + 1_984);

        let msg = P2pMessage::SyncChunkResponse {
            snapshot_id: 7,
            page: 0,
            total_pages: 1,
            items: items.clone(),
        };
        assert_eq!(P2pMessage::decode(&msg.encode()), Some(msg));

        // A corrupted bundle (Schnorr key not on the curve) is rejected.
        let mut out = Vec::new();
        items[1].encode_into(&mut out);
        out[33..65].fill(0xff);
        assert!(SyncItem::decode_from(&out, &mut 0).is_none());
    }

    #[test]
    fn p2p_node_release_swarm_messages_round_trip() {
        let msgs = vec![
            P2pMessage::AnnounceNodeRelease {
                manifest_text: "format=XCR_NODE_RELEASE_V1\nbuild_number=150\n".to_owned(),
            },
            P2pMessage::RequestReleaseChunk {
                build_number: 150,
                target: "linux-x86_64".to_owned(),
                chunk_index: 2,
            },
            P2pMessage::ReleaseChunkData {
                build_number: 150,
                target: "linux-x86_64".to_owned(),
                chunk_index: 2,
                total_chunks: 8,
                chunk_bytes: vec![0x7f; 32 * 1024],
                merkle_proof: vec![Hash32::from_bytes([1; 32]), Hash32::from_bytes([2; 32])],
            },
        ];
        for m in msgs {
            assert_eq!(P2pMessage::decode(&m.encode()), Some(m));
        }
    }

    #[test]
    fn genesis_proof_carries_a_bounded_header_chain_and_no_header_pair() {
        let chain = |n: usize| -> Vec<[u8; 80]> { (0..n).map(|i| [i as u8; 80]).collect() };
        for n in [MIN_GENESIS_CHAIN_HEADERS, 300, MAX_GENESIS_CHAIN_HEADERS] {
            let msg = P2pMessage::AnnounceGenesisProof { headers: chain(n) };
            let raw = msg.encode();
            assert_eq!(raw.len(), 1 + 2 + n * 80);
            assert_eq!(raw.len(), msg.encoded_size_hint());
            assert_eq!(P2pMessage::decode(&raw), Some(msg));
        }
        // The largest proof fits one fragmented transport packet with room for framing.
        const {
            assert!(
                1 + 2 + MAX_GENESIS_CHAIN_HEADERS * 80
                    < crate::transport::MAX_FRAGMENTED_PACKET_BYTES / 2
            )
        };

        // Too few or too many headers, a count that disagrees with the bytes, trailing bytes.
        for n in [
            0,
            1,
            2,
            MIN_GENESIS_CHAIN_HEADERS - 1,
            MAX_GENESIS_CHAIN_HEADERS + 1,
        ] {
            let raw = P2pMessage::AnnounceGenesisProof { headers: chain(n) }.encode_unchecked();
            assert!(P2pMessage::decode(&raw).is_none(), "{n} headers");
        }
        let good = P2pMessage::AnnounceGenesisProof { headers: chain(8) }.encode();
        assert!(P2pMessage::decode(&good[..good.len() - 1]).is_none());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(P2pMessage::decode(&trailing).is_none());
        let mut overclaims = good.clone();
        overclaims[1..3].copy_from_slice(&(MAX_GENESIS_CHAIN_HEADERS as u16).to_le_bytes());
        assert!(P2pMessage::decode(&overclaims).is_none());
        let mut forged_count = vec![27u8];
        forged_count.extend_from_slice(&u16::MAX.to_le_bytes());
        assert!(P2pMessage::decode(&forged_count).is_none());

        // The retired 161-byte message (tag, parent header, child header) is not accepted,
        // whatever its first bytes happen to be.
        for fill in [0x00u8, 0x02, 0x07, 0xff] {
            let mut legacy = vec![27u8];
            legacy.extend_from_slice(&[fill; 160]);
            assert!(P2pMessage::decode(&legacy).is_none(), "fill {fill:#x}");
        }

        let ask = P2pMessage::RequestGenesisProof;
        assert_eq!(ask.encode(), vec![34u8]);
        assert_eq!(ask.encoded_size_hint(), 1);
        assert_eq!(P2pMessage::decode(&[34]), Some(ask));
        assert!(P2pMessage::decode(&[34, 0]).is_none());
    }

    #[test]
    fn forged_length_headers_on_tiny_packets_never_overallocate_or_panic() {
        // Forged `SyncChunkResponse` claiming 2,048 items in 21 bytes (~4.1 MB if uncapped):
        let mut forged_sync = vec![11u8];
        forged_sync.extend_from_slice(&7u64.to_le_bytes());
        forged_sync.extend_from_slice(&0u32.to_le_bytes());
        forged_sync.extend_from_slice(&1u32.to_le_bytes());
        forged_sync.extend_from_slice(&(MAX_SYNC_PAGE_ITEMS as u32).to_le_bytes());
        assert!(P2pMessage::decode(&forged_sync).is_none());

        // Forged `DiscoverPong` claiming `u32::MAX` peers in 12 bytes:
        let mut forged_pong = vec![2u8, 4, 8, 8, 8, 8, 0x1d, 0x25];
        forged_pong.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(P2pMessage::decode(&forged_pong).is_none());

        // A forged genesis seal claiming 512 shares on a truncated slice:
        let mut forged_seal = vec![44u8];
        forged_seal.extend_from_slice(&1u64.to_le_bytes());
        forged_seal.extend_from_slice(&0u64.to_le_bytes());
        forged_seal.extend_from_slice(&(MAX_EPOCH_SEAL_SHARES as u32).to_le_bytes());
        assert!(P2pMessage::decode(&forged_seal).is_none());

        // The retired uncertified seal (tag 12) and optional-certificate seal (tag 28) no
        // longer decode at all, whatever follows the tag.
        for tag in [12u8, 28u8] {
            let mut retired = vec![tag];
            retired.extend_from_slice(&1u64.to_le_bytes());
            retired.extend_from_slice(&0u64.to_le_bytes());
            retired.extend_from_slice(&0u32.to_le_bytes());
            assert!(P2pMessage::decode(&retired).is_none());
            retired.push(0);
            assert!(P2pMessage::decode(&retired).is_none());
        }

        // Forged `CommitSummary` and `RequestCommits` claiming 64 hashes in 5 bytes:
        for tag in [13u8, 14u8] {
            let mut pkt = vec![tag];
            pkt.extend_from_slice(&64u32.to_le_bytes());
            assert!(P2pMessage::decode(&pkt).is_none());
        }

        // Forged `SyncItem::EpochProof` claiming 512 shares in 53 bytes:
        let mut forged_proof = vec![15u8];
        forged_proof.extend_from_slice(&[0xaa; 32]);
        forged_proof.extend_from_slice(&1u128.to_le_bytes());
        forged_proof.extend_from_slice(&(MAX_EPOCH_SEAL_SHARES as u32).to_le_bytes());
        assert!(SyncItem::decode_from(&forged_proof, &mut 0).is_none());

        // Forged `GossipShare` claiming `u32::MAX` parent hashes:
        let mut forged_share = vec![5u8];
        forged_share.extend_from_slice(&[0x11; 32]);
        forged_share.extend_from_slice(&1u64.to_le_bytes());
        forged_share.extend_from_slice(&[0x22; 32]);
        forged_share.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(P2pMessage::decode(&forged_share).is_none());
    }
}
