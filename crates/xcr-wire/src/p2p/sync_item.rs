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
    /// Epoch 0's seal, which no committee certifies: it is valid by the work of its shares
    /// alone. With the committee it elects for Epoch 1 (address, key, weight).
    GenesisSealLink {
        header: SealHeader,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
        next_committee: Vec<(Address, PublicKey, u64)>,
    },
    /// A later seal: its header, the certificate of the committee that decided it, and the
    /// committee it elects for the next epoch (address, key, weight). A chain of these from a
    /// point the joiner already trusts is how it learns the epoch, its seed and its committee.
    SealLink {
        header: SealHeader,
        certificate: SealCertificate,
        next_committee: Vec<(Address, PublicKey, u64)>,
    },
    /// A checkpoint seal reached from the previous checkpoint seal in one step: its header, the
    /// handover the committee elected by the previous checkpoint seal signed to it, and the
    /// committee it elects for the next epoch. The seals in between are skipped.
    HandoverSealLink {
        header: SealHeader,
        handover: HandoverCertificate,
        next_committee: Vec<(Address, PublicKey, u64)>,
    },
    /// The contents of the seal the snapshot was taken right after, which the joiner checks
    /// against that seal's header. The shares set the next epoch's difficulty.
    SealBody {
        epoch: EpochId,
        ops: Vec<Hash32>,
        reserves: SealReserves,
        settled_fees: Amount,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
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
/// Minimum wire size of `(ComputeShare, PublicKey, PublicKey)` (`125` min share + `33` + `33`).
pub(super) const MIN_SHARE_TUPLE_WIRE_BYTES: usize = 191;
/// Wire size of a `Hash32`.
pub(super) const HASH32_WIRE_BYTES: usize = 32;
/// Frame flag: the item holds state an importing node can't do without.
pub(super) const SYNC_ITEM_CRITICAL: u8 = 0x01;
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
        if !sync_item_table::is_known_tag(tag) {
            return Some(Self::Unrecognized {
                critical: flags & SYNC_ITEM_CRITICAL != 0,
                body: body.to_vec(),
            });
        }
        let mut inner = 0usize;
        let item = Self::decode_from(body, &mut inner)?;
        (inner == body.len()).then_some(item)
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
