// SPDX-License-Identifier: Apache-2.0

//! Catch-up sync items: one piece of ledger state each, their framed bytes, and how items are split into pages.

use super::*;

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
pub(super) const SYNC_PAGE_HEADER_BYTES: usize = 1 + 8 + 4 + 4 + 4;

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
pub(super) const SYNC_ITEM_FRAME_BYTES: usize = 1 + 4;
/// Minimum wire size of a framed `SyncItem` (`flags: u8` + `len: u32` + `>= 1` body byte).
pub(super) const MIN_FRAMED_SYNC_ITEM_BYTES: usize = SYNC_ITEM_FRAME_BYTES + 1;
/// Minimum wire size of `(ComputeShare, PublicKey, PublicKey)` (`125` min share + `33` + `33`).
pub(super) const MIN_SHARE_TUPLE_WIRE_BYTES: usize = 191;
/// Minimum wire size of a `PeerDescriptor` (`32` address + `32` x25519 + `7` IPv4 socket).
pub(super) const MIN_PEER_DESCRIPTOR_WIRE_BYTES: usize = 71;
/// Wire size of a `Hash32`.
pub(super) const HASH32_WIRE_BYTES: usize = 32;
/// Frame flag: the item holds state an importing node can't do without.
pub(super) const SYNC_ITEM_CRITICAL: u8 = 0x01;
/// Tags this release decodes. A frame starting with one of these that fails to decode is
/// corrupt, not new.
pub(super) const KNOWN_SYNC_ITEM_TAGS: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15];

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

    pub(super) fn encode_into_unchecked(&self, out: &mut Vec<u8>) {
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
