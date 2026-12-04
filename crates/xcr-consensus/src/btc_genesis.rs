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

//! Bitcoin header-chain anchor for the Mainnet `Epoch 0` seed.
//!
//! Mainnet takes its `Epoch 0` seed from the first Bitcoin block of 2027. Every honest node must
//! pick the same block, whichever Bitcoin peer or Credits peer hands it the headers. A bare
//! "parent before midnight, child after midnight" header pair cannot promise that:
//!
//! - Bitcoin block times are not sorted (a block's time only has to exceed the median of the
//!   previous 11), so one chain can hold several such pairs.
//! - Two miners can find competing blocks at the same height, and a pair says nothing about
//!   which of them the Bitcoin network kept.
//! - A header that only has to satisfy its own `nBits` can be mined at a target its author chose.
//!
//! So the proof here is a whole chain, and the verifier is the header part of a Bitcoin node:
//!
//! 1. **Anchored.** The release pins one deeply buried Bitcoin block, the
//!    [`BitcoinCheckpoint`]. A proof is the unbroken run of headers that follows it: the first
//!    header names the checkpoint as its parent, and every later one names the header before it.
//! 2. **Real difficulty.** Every header must carry exactly the `nBits` Bitcoin's own rule gives
//!    for its height (the parent's value, or the 2,016-block retarget at a period boundary) and
//!    must meet that target. Nobody chooses an easier one.
//! 3. **One crossing block.** The crossing block is the lowest-height header after the
//!    checkpoint whose time is at or after the genesis time. It is found by walking up from the
//!    checkpoint, so non-sorted times cannot produce a second candidate on the same chain.
//! 4. **Buried.** At least [`GENESIS_CROSSING_CONFIRMATIONS`] valid headers must follow the
//!    crossing block. A block that lost a race at that height never collects them.
//!
//! Any two proofs that pass therefore share every header from the checkpoint up to the crossing
//! block, unless someone has mined a competing branch of at least
//! `1 + GENESIS_CROSSING_CONFIRMATIONS` blocks at Bitcoin's real difficulty. A longer proof, or
//! one with a different tip, gives the same crossing block and the same seed.

use xcr_crypto::sha256;
use xcr_types::Hash32;

/// Size of a serialized Bitcoin block header.
pub const BITCOIN_HEADER_BYTES: usize = 80;

/// Bitcoin recomputes its proof-of-work target every this many blocks.
pub const BITCOIN_RETARGET_INTERVAL: u32 = 2_016;

/// The time Bitcoin aims to spend on one retarget period: two weeks.
pub const BITCOIN_TARGET_TIMESPAN_SECS: i64 = 14 * 24 * 3_600;

/// The easiest target Bitcoin Mainnet allows, in compact `nBits` form.
pub const BITCOIN_MAINNET_POW_LIMIT_BITS: u32 = 0x1d00_ffff;

/// Bitcoin nodes refuse a block dated more than two hours ahead of their clock; so does the
/// genesis verifier.
pub const BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS: u64 = 2 * 3_600;

/// Valid headers that must follow the crossing block before `Epoch 0` may be derived from it.
pub const GENESIS_CROSSING_CONFIRMATIONS: usize = 6;

/// Fewest headers a proof can hold: the crossing block and its confirmations.
pub const MIN_GENESIS_CHAIN_HEADERS: usize = 1 + GENESIS_CROSSING_CONFIRMATIONS;

/// Most headers a proof may hold (`46,080` bytes): about four days of Bitcoin blocks, twice the
/// distance from a checkpoint pinned 48 hours before genesis to the buried crossing block.
pub const MAX_GENESIS_CHAIN_HEADERS: usize = 576;

/// The pinned checkpoint must be dated at least this long before the genesis time. A Bitcoin
/// block cannot be dated more than two hours ahead of real time, so no block below such a
/// checkpoint can carry a time at or after genesis: the first crossing above the checkpoint is
/// the first crossing on the chain.
pub const GENESIS_CHECKPOINT_MIN_LEAD_SECS: u64 = BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS;

/// Sanity floor on Mainnet: every header, the checkpoint included, must also hash below
/// `2^(256 - 68)`. Real Bitcoin difficulty is far beyond it; the floor only catches a checkpoint
/// pinned from the wrong network.
pub const MAINNET_BTC_HEADER_MIN_ZERO_BITS: u32 = 68;

/// The limits headers are checked against. Mainnet always uses
/// [`BITCOIN_MAINNET_HEADER_RULES`]; tests pass an easy limit so synthetic chains mine quickly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitcoinHeaderRules {
    /// Easiest allowed target, in compact form. A retarget never goes above it.
    pub pow_limit_bits: u32,
    /// Every header hash must have at least this many leading zero bits.
    pub min_zero_bits: u32,
}

/// Bitcoin Mainnet's limits.
pub const BITCOIN_MAINNET_HEADER_RULES: BitcoinHeaderRules = BitcoinHeaderRules {
    pow_limit_bits: BITCOIN_MAINNET_POW_LIMIT_BITS,
    min_zero_bits: MAINNET_BTC_HEADER_MIN_ZERO_BITS,
};

/// The Bitcoin block every Mainnet genesis proof must start from.
///
/// **Not pinned yet, on purpose.** The block has to be about 24 to 48 hours older than
/// `2027-01-01T00:00:00Z` and already buried under at least 100 Bitcoin blocks, so it can only be
/// chosen for the final readiness release around 2026-12-30. Until then this is `None`:
/// [`verify_mainnet_genesis_chain`] refuses every proof, Mainnet stays in standby, and the test
/// `mainnet_bitcoin_genesis_checkpoint_is_pinned` fails so the release cannot ship without it.
///
/// To pin it (`docs/RELEASE_AND_OPERATIONS.md`, "Pinning the Bitcoin genesis checkpoint"):
///
/// ```text
/// Some(BitcoinCheckpoint::from_header_hex(
///     HEIGHT,              // bitcoin-cli getblockcount, minus at least 100
///     "<160 hex chars>",   // bitcoin-cli getblockheader $(bitcoin-cli getblockhash HEIGHT) false
///     PERIOD_START_TIME,   // "time" of the block at height HEIGHT - HEIGHT % 2016
/// ))
/// ```
///
/// There is no flag, file or environment variable that replaces this value.
pub const MAINNET_BTC_GENESIS_CHECKPOINT: Option<BitcoinCheckpoint> = None;

/// The Bitcoin block Mainnet's `Epoch 0` was seeded from, for releases cut **after** launch.
///
/// `None` until then, and nothing before launch depends on it. Once the network has started,
/// the first later release should set this to the crossing block every node logged
/// (`[GENESIS] Mainnet Epoch 0 unlocked: ... BTC <hash> ...`), as
/// `Some(bitcoin_block_hash_from_hex("<64 hex chars>"))`. From that release on a proof is
/// accepted only if it selects exactly this block, so a node joining years later cannot be
/// handed a branch that someone mined privately after the fact.
pub const MAINNET_BTC_GENESIS_CROSSING: Option<Hash32> = None;

/// The pinned checkpoint may not be older than this before genesis, so the proof up to the
/// buried crossing block fits in [`MAX_GENESIS_CHAIN_HEADERS`] with room to spare.
pub const MAINNET_CHECKPOINT_MAX_LEAD_SECS: u64 = 72 * 3_600;

/// The pinned checkpoint must be at least this old at genesis: half a day, far more than the
/// two hours [`GENESIS_CHECKPOINT_MIN_LEAD_SECS`] strictly needs.
pub const MAINNET_CHECKPOINT_MIN_LEAD_SECS: u64 = 12 * 3_600;

/// The one way Mainnet accepts a genesis proof: against the compiled-in
/// [`MAINNET_BTC_GENESIS_CHECKPOINT`], Bitcoin Mainnet's difficulty rules and
/// [`MAINNET_GENESIS_UNIX`](crate::MAINNET_GENESIS_UNIX). Fails closed while the checkpoint is
/// not pinned or the genesis time has not come.
pub fn verify_mainnet_genesis_chain(
    proof: &BitcoinGenesisChainProof,
    now_unix: u64,
) -> Result<GenesisCrossing, &'static str> {
    let Some(checkpoint) = MAINNET_BTC_GENESIS_CHECKPOINT else {
        return Err(
            "this release has no pinned Bitcoin genesis checkpoint, so Mainnet cannot be unlocked with it",
        );
    };
    if now_unix < crate::MAINNET_GENESIS_UNIX {
        return Err("Mainnet Genesis window (2027-01-01T00:00:00Z) has not opened yet");
    }
    let crossing = proof.verify_from_checkpoint(
        &checkpoint,
        &BITCOIN_MAINNET_HEADER_RULES,
        crate::MAINNET_GENESIS_UNIX,
        now_unix,
    )?;
    check_recorded_crossing(&crossing, MAINNET_BTC_GENESIS_CROSSING.as_ref())?;
    Ok(crossing)
}

/// Refuses a verified crossing block that is not the one a post-launch release recorded
/// ([`MAINNET_BTC_GENESIS_CROSSING`]). With nothing recorded, every verified crossing passes.
fn check_recorded_crossing(
    crossing: &GenesisCrossing,
    recorded: Option<&Hash32>,
) -> Result<(), &'static str> {
    match recorded {
        Some(hash) if *hash != crossing.block_hash => {
            Err("Bitcoin header chain selects a different block than the one Mainnet started from")
        }
        _ => Ok(()),
    }
}

/// Computes standard Bitcoin `SHA256d(header_80)` in internal byte order.
pub fn bitcoin_sha256d(header_80: &[u8; 80]) -> [u8; 32] {
    let first = sha256(header_80);
    sha256(&first)
}

/// The header's `nTime` field.
pub fn bitcoin_header_time(header_80: &[u8; 80]) -> u32 {
    u32::from_le_bytes([header_80[68], header_80[69], header_80[70], header_80[71]])
}

/// The header's compact `nBits` target field.
pub fn bitcoin_header_bits(header_80: &[u8; 80]) -> u32 {
    u32::from_le_bytes([header_80[72], header_80[73], header_80[74], header_80[75]])
}

/// Expands a Bitcoin 32-bit compact `nBits` field into a 32-byte big-endian target threshold.
pub fn expand_bitcoin_compact_target(bits: u32) -> Option<[u8; 32]> {
    let exp = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    let negative = (bits & 0x0080_0000) != 0;
    if mantissa == 0 || negative || exp > 32 {
        return None;
    }
    let mut target_be = [0u8; 32];
    if exp <= 3 {
        let shifted = mantissa >> (8 * (3 - exp));
        if shifted == 0 {
            return None;
        }
        target_be[29] = ((shifted >> 16) & 0xff) as u8;
        target_be[30] = ((shifted >> 8) & 0xff) as u8;
        target_be[31] = (shifted & 0xff) as u8;
    } else {
        let idx = 32 - exp;
        target_be[idx] = ((mantissa >> 16) & 0xff) as u8;
        if idx + 1 < 32 {
            target_be[idx + 1] = ((mantissa >> 8) & 0xff) as u8;
        }
        if idx + 2 < 32 {
            target_be[idx + 2] = (mantissa & 0xff) as u8;
        }
    }
    Some(target_be)
}

/// Packs a 32-byte big-endian target into Bitcoin's compact `nBits` form, exactly as Bitcoin
/// does: the top three bytes are kept, and a fourth zero byte is put in front when the top bit
/// would otherwise read as a sign.
pub fn compact_from_bitcoin_target(target_be: &[u8; 32]) -> u32 {
    let Some(first) = target_be.iter().position(|&b| b != 0) else {
        return 0;
    };
    let mut size = 32 - first;
    let byte = |i: usize| u32::from(target_be.get(i).copied().unwrap_or(0));
    let mut mantissa = (byte(first) << 16) | (byte(first + 1) << 8) | byte(first + 2);
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        size += 1;
    }
    mantissa | ((size as u32) << 24)
}

/// Bitcoin's retarget rule: the `nBits` required of the first block of a new 2,016-block
/// period.
///
/// `prev_bits` and `period_last_time` come from the last block of the period that just ended,
/// `period_first_time` from its first block. The old target is scaled by the time the period
/// took over two weeks, with that time held between half a week and eight weeks, and the result
/// is never easier than `pow_limit_bits`. On Mainnet values this is bit-for-bit what Bitcoin
/// nodes compute; with a test limit easier than Mainnet's it uses exact arithmetic where
/// Bitcoin's 256-bit integer would wrap.
pub fn bitcoin_next_work_required(
    prev_bits: u32,
    period_first_time: u32,
    period_last_time: u32,
    pow_limit_bits: u32,
) -> Option<u32> {
    let limit = expand_bitcoin_compact_target(pow_limit_bits)?;
    let prev_target = expand_bitcoin_compact_target(prev_bits)?;
    let actual = (i64::from(period_last_time) - i64::from(period_first_time)).clamp(
        BITCOIN_TARGET_TIMESPAN_SECS / 4,
        BITCOIN_TARGET_TIMESPAN_SECS * 4,
    ) as u64;

    // `prev_target * actual / two weeks` on nine 32-bit limbs, lowest first: 256 bits times a
    // 23-bit factor always fits in 288.
    let mut limbs = [0u32; 9];
    for (i, limb) in limbs.iter_mut().take(8).enumerate() {
        let at = 28 - 4 * i;
        *limb = u32::from_be_bytes([
            prev_target[at],
            prev_target[at + 1],
            prev_target[at + 2],
            prev_target[at + 3],
        ]);
    }
    let mut carry = 0u64;
    for limb in &mut limbs {
        let v = u64::from(*limb) * actual + carry;
        *limb = v as u32;
        carry = v >> 32;
    }
    let mut rem = 0u64;
    for limb in limbs.iter_mut().rev() {
        let v = (rem << 32) | u64::from(*limb);
        *limb = (v / BITCOIN_TARGET_TIMESPAN_SECS as u64) as u32;
        rem = v % BITCOIN_TARGET_TIMESPAN_SECS as u64;
    }
    let mut new_target = [0u8; 32];
    for (i, limb) in limbs.iter().take(8).enumerate() {
        let at = 28 - 4 * i;
        new_target[at..at + 4].copy_from_slice(&limb.to_be_bytes());
    }
    if limbs[8] != 0 || new_target > limit {
        new_target = limit;
    }
    Some(compact_from_bitcoin_target(&new_target))
}

/// Verifies a single 80-byte Bitcoin block header against the target its own `nBits` states and
/// a minimum leading-zero floor, returning `(internal_sha256d, big_endian_block_hash)`.
///
/// This alone does not show the header belongs to Bitcoin: its `nBits` must also be the value
/// the chain requires, which [`BitcoinGenesisChainProof::verify_from_checkpoint`] checks.
pub fn verify_bitcoin_header_pow(
    header_80: &[u8; 80],
    min_leading_zero_bits: u32,
) -> Result<([u8; 32], Hash32), &'static str> {
    let target_be = expand_bitcoin_compact_target(bitcoin_header_bits(header_80))
        .ok_or("invalid Bitcoin nBits compact target")?;
    let internal = bitcoin_sha256d(header_80);
    let mut hash_be = internal;
    hash_be.reverse();
    if hash_be > target_be {
        return Err("Bitcoin header SHA-256d exceeds its nBits PoW target");
    }
    let h = Hash32::from_bytes(hash_be);
    if h.leading_zeros() < min_leading_zero_bits {
        return Err("Bitcoin header PoW difficulty is below the network's minimum zero-bit floor");
    }
    Ok((internal, h))
}

/// Decodes exactly `2 * N` hexadecimal characters. Meant for constants: anything else fails the
/// build.
const fn hex_constant<const N: usize>(hex: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("a pinned Bitcoin constant must be hexadecimal"),
        }
    }
    let hex = hex.as_bytes();
    assert!(
        hex.len() == 2 * N,
        "a pinned Bitcoin constant has the wrong number of hex characters"
    );
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]);
        i += 1;
    }
    out
}

/// A Bitcoin block hash written the way block explorers and `bitcoin-cli` show it (64 hex
/// characters). Meant for [`MAINNET_BTC_GENESIS_CROSSING`]: a malformed string fails the build.
pub const fn bitcoin_block_hash_from_hex(hash_hex: &str) -> Hash32 {
    Hash32::from_bytes(hex_constant(hash_hex))
}

/// A Bitcoin block the release pins as the starting point of every genesis proof.
///
/// It must be a block of Bitcoin's main chain that is already buried far too deep to be
/// replaced when the release is cut, and dated before the genesis time (see
/// `docs/RELEASE_AND_OPERATIONS.md`, "Pinning the Bitcoin genesis checkpoint").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitcoinCheckpoint {
    /// The block's height on Bitcoin's main chain.
    pub height: u32,
    /// The block's raw 80-byte header. Its hash, `nBits` and time are read from it, so a mistyped
    /// header fails its own proof-of-work check.
    pub header: [u8; 80],
    /// `nTime` of the first block of the retarget period the checkpoint is in: the block at
    /// height `height - height % 2016`. The verifier needs it only when a proof runs past the
    /// end of that period, to compute the next target. When the checkpoint itself opens a
    /// period, this is the checkpoint's own time.
    pub period_start_time: u32,
}

impl BitcoinCheckpoint {
    /// Builds a checkpoint from the 160 hexadecimal characters `bitcoin-cli getblockheader
    /// <hash> false` prints. Meant for constants: a malformed string fails the build.
    pub const fn from_header_hex(height: u32, header_hex: &str, period_start_time: u32) -> Self {
        Self {
            height,
            header: hex_constant(header_hex),
            period_start_time,
        }
    }

    /// The block hash as block explorers show it (big-endian).
    pub fn block_hash(&self) -> Hash32 {
        let mut hash_be = bitcoin_sha256d(&self.header);
        hash_be.reverse();
        Hash32::from_bytes(hash_be)
    }

    /// The checkpoint block's `nTime`.
    pub fn time(&self) -> u32 {
        bitcoin_header_time(&self.header)
    }

    /// The checkpoint block's compact target.
    pub fn bits(&self) -> u32 {
        bitcoin_header_bits(&self.header)
    }

    /// Checks the checkpoint against itself: a valid header at a permitted target, dated early
    /// enough before `target_unix`, with a period start that can belong to it. Run before every
    /// proof, so a bad pin refuses every proof instead of accepting a wrong one.
    pub fn check(&self, rules: &BitcoinHeaderRules, target_unix: u64) -> Result<(), &'static str> {
        let limit = expand_bitcoin_compact_target(rules.pow_limit_bits)
            .ok_or("invalid Bitcoin proof-of-work limit")?;
        let target = expand_bitcoin_compact_target(self.bits())
            .ok_or("Bitcoin checkpoint header has an invalid nBits target")?;
        if target > limit {
            return Err("Bitcoin checkpoint target is easier than the proof-of-work limit");
        }
        verify_bitcoin_header_pow(&self.header, rules.min_zero_bits)
            .map_err(|_| "Bitcoin checkpoint header fails its own proof of work")?;
        let time = u64::from(self.time());
        if time.saturating_add(GENESIS_CHECKPOINT_MIN_LEAD_SECS) >= target_unix {
            return Err("Bitcoin checkpoint must be dated more than 2 hours before genesis");
        }
        let into_period = i64::from(self.time()) - i64::from(self.period_start_time);
        if self.height.is_multiple_of(BITCOIN_RETARGET_INTERVAL) {
            if into_period != 0 {
                return Err(
                    "Bitcoin checkpoint opens a retarget period, so its period start time must be its own time",
                );
            }
        } else if into_period < -(BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS as i64)
            || into_period > BITCOIN_TARGET_TIMESPAN_SECS * 4
        {
            return Err("Bitcoin checkpoint period start time cannot belong to its period");
        }
        Ok(())
    }

    /// Test helper: mines a checkpoint header with the given time and target.
    pub fn mine_for_test(
        height: u32,
        time: u32,
        period_start_time: u32,
        bits: u32,
        min_zero_bits: u32,
        tag: u8,
    ) -> Self {
        Self {
            height,
            header: mine_bitcoin_header_for_test([tag; 32], time, bits, min_zero_bits, tag),
            period_start_time,
        }
    }
}

/// Test helper: mines one header on top of `prev_internal` at exactly `bits`. Only practical for
/// easy targets (a few leading zero bits).
pub fn mine_bitcoin_header_for_test(
    prev_internal: [u8; 32],
    time: u32,
    bits: u32,
    min_zero_bits: u32,
    tag: u8,
) -> [u8; 80] {
    let mut hdr = [0u8; 80];
    hdr[..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
    hdr[4..36].copy_from_slice(&prev_internal);
    hdr[36..68].copy_from_slice(&[tag; 32]);
    hdr[68..72].copy_from_slice(&time.to_le_bytes());
    hdr[72..76].copy_from_slice(&bits.to_le_bytes());
    for nonce in 0..=u32::MAX {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        if verify_bitcoin_header_pow(&hdr, min_zero_bits).is_ok() {
            return hdr;
        }
    }
    unreachable!("test Bitcoin header PoW always converges for easy targets")
}

/// Where a header chain stands after some headers: what the next header must link to and which
/// target it must carry. Shared by the verifier and the test miner so they cannot disagree.
struct ChainCursor {
    height: u32,
    internal_hash: [u8; 32],
    bits: u32,
    time: u32,
    period_start_time: u32,
}

impl ChainCursor {
    fn at(checkpoint: &BitcoinCheckpoint) -> Self {
        Self {
            height: checkpoint.height,
            internal_hash: bitcoin_sha256d(&checkpoint.header),
            bits: checkpoint.bits(),
            time: checkpoint.time(),
            period_start_time: checkpoint.period_start_time,
        }
    }

    fn next_height(&self) -> Result<u32, &'static str> {
        self.height
            .checked_add(1)
            .ok_or("Bitcoin block height overflow")
    }

    /// The `nBits` Bitcoin requires of the next header.
    fn next_bits(&self, rules: &BitcoinHeaderRules) -> Result<u32, &'static str> {
        if self
            .next_height()?
            .is_multiple_of(BITCOIN_RETARGET_INTERVAL)
        {
            bitcoin_next_work_required(
                self.bits,
                self.period_start_time,
                self.time,
                rules.pow_limit_bits,
            )
            .ok_or("Bitcoin retarget could not be computed")
        } else {
            Ok(self.bits)
        }
    }

    fn advance(&mut self, header: &[u8; 80], internal_hash: [u8; 32]) -> Result<(), &'static str> {
        self.height = self.next_height()?;
        self.internal_hash = internal_hash;
        self.bits = bitcoin_header_bits(header);
        self.time = bitcoin_header_time(header);
        if self.height.is_multiple_of(BITCOIN_RETARGET_INTERVAL) {
            self.period_start_time = self.time;
        }
        Ok(())
    }
}

/// The block a verified proof selects: the lowest-height block above the checkpoint dated at or
/// after the genesis time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisCrossing {
    /// The block hash as block explorers show it (big-endian). `Epoch 0` is derived from it.
    pub block_hash: Hash32,
    /// The block's height on Bitcoin's chain.
    pub height: u32,
    /// The block's `nTime`.
    pub time: u32,
    /// The block's position in the proof's header list.
    pub index: usize,
}

/// A run of consecutive Bitcoin headers starting right after the pinned checkpoint
/// (`headers[0]` is the checkpoint's child) and reaching at least
/// [`GENESIS_CROSSING_CONFIRMATIONS`] headers past the crossing block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinGenesisChainProof {
    pub headers: Vec<[u8; 80]>,
}

impl BitcoinGenesisChainProof {
    pub fn new(headers: Vec<[u8; 80]>) -> Result<Self, &'static str> {
        check_header_count(headers.len())?;
        Ok(Self { headers })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// The headers back to back, 80 bytes each: the form kept in `genesis_headers.bin` and given
    /// to `xcr-cli unlock-genesis-headers`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.headers.len() * BITCOIN_HEADER_BYTES);
        for hdr in &self.headers {
            out.extend_from_slice(hdr);
        }
        out
    }

    /// Parses back-to-back headers. `None` unless the length is a whole number of headers
    /// between [`MIN_GENESIS_CHAIN_HEADERS`] and [`MAX_GENESIS_CHAIN_HEADERS`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (chunks, rem) = bytes.as_chunks::<80>();
        if !rem.is_empty() || check_header_count(chunks.len()).is_err() {
            return None;
        }
        Some(Self {
            headers: chunks.to_vec(),
        })
    }

    /// Verifies the whole chain from `checkpoint` and returns the crossing block for
    /// `target_unix`.
    ///
    /// Every header must link to the one before it (the first to the checkpoint), carry exactly
    /// the `nBits` Bitcoin requires at its height, meet that target, and not be dated more than
    /// two hours after `now_unix`. The crossing block is the first header dated at or after
    /// `target_unix`, and at least [`GENESIS_CROSSING_CONFIRMATIONS`] headers must follow it.
    /// Headers past that depth are checked the same way and change nothing about the result.
    ///
    /// Block times are otherwise taken as they are. Bitcoin's median-time rule holds on the real
    /// chain by itself, and enforcing it here would not make a forged branch any more expensive:
    /// the cost of a forgery is the proof of work, which is checked in full.
    pub fn verify_from_checkpoint(
        &self,
        checkpoint: &BitcoinCheckpoint,
        rules: &BitcoinHeaderRules,
        target_unix: u64,
        now_unix: u64,
    ) -> Result<GenesisCrossing, &'static str> {
        check_header_count(self.headers.len())?;
        checkpoint.check(rules, target_unix)?;
        let latest_time = now_unix.saturating_add(BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS);
        let mut cursor = ChainCursor::at(checkpoint);
        let mut crossing: Option<GenesisCrossing> = None;
        for (index, hdr) in self.headers.iter().enumerate() {
            if hdr[4..36] != cursor.internal_hash {
                return Err(if index == 0 {
                    "Bitcoin header chain does not start at the pinned checkpoint"
                } else {
                    "Bitcoin header prev_block_hash does not match the header before it"
                });
            }
            if bitcoin_header_bits(hdr) != cursor.next_bits(rules)? {
                return Err(
                    "Bitcoin header nBits is not the target Bitcoin requires at its height",
                );
            }
            let (internal, block_hash) = verify_bitcoin_header_pow(hdr, rules.min_zero_bits)?;
            let time = bitcoin_header_time(hdr);
            if u64::from(time) > latest_time {
                return Err("Bitcoin header is dated more than 2 hours ahead of this node's clock");
            }
            cursor.advance(hdr, internal)?;
            if crossing.is_none() && u64::from(time) >= target_unix {
                crossing = Some(GenesisCrossing {
                    block_hash,
                    height: cursor.height,
                    time,
                    index,
                });
            }
        }
        let crossing =
            crossing.ok_or("Bitcoin header chain has no block at or after the genesis time yet")?;
        if self.headers.len() - 1 - crossing.index < GENESIS_CROSSING_CONFIRMATIONS {
            return Err("the first Bitcoin block at or after genesis needs 6 confirmations");
        }
        Ok(crossing)
    }

    /// The shortest proof for the same crossing block: everything up to its last required
    /// confirmation. Nodes keep and pass on this form, so honest nodes relay identical bytes.
    pub fn canonical(&self, crossing: &GenesisCrossing) -> Self {
        let keep = (crossing.index + 1 + GENESIS_CROSSING_CONFIRMATIONS).min(self.headers.len());
        Self {
            headers: self.headers[..keep].to_vec(),
        }
    }

    /// Test helper: mines one header per entry of `block_times` on top of `checkpoint`.
    pub fn mine_for_test(
        checkpoint: &BitcoinCheckpoint,
        rules: &BitcoinHeaderRules,
        block_times: &[u32],
        tag: u8,
    ) -> Self {
        Self::mine_onto_for_test(checkpoint, rules, &[], block_times, tag)
    }

    /// Test helper: keeps `prefix` (headers already mined on `checkpoint`) and mines one more
    /// header per entry of `block_times` on top of it, each at the target Bitcoin's rule
    /// requires. A different `tag` gives different blocks, which is how tests build forks.
    pub fn mine_onto_for_test(
        checkpoint: &BitcoinCheckpoint,
        rules: &BitcoinHeaderRules,
        prefix: &[[u8; 80]],
        block_times: &[u32],
        tag: u8,
    ) -> Self {
        let mut cursor = ChainCursor::at(checkpoint);
        let mut headers = prefix.to_vec();
        for hdr in prefix {
            cursor
                .advance(hdr, bitcoin_sha256d(hdr))
                .expect("test chain height fits");
        }
        for &time in block_times {
            let bits = cursor.next_bits(rules).expect("test retarget computes");
            let hdr = mine_bitcoin_header_for_test(
                cursor.internal_hash,
                time,
                bits,
                rules.min_zero_bits,
                tag,
            );
            cursor
                .advance(&hdr, bitcoin_sha256d(&hdr))
                .expect("test chain height fits");
            headers.push(hdr);
        }
        Self { headers }
    }
}

fn check_header_count(count: usize) -> Result<(), &'static str> {
    if count < MIN_GENESIS_CHAIN_HEADERS {
        return Err(
            "Bitcoin genesis proof needs at least 7 headers: the crossing block and 6 confirmations",
        );
    }
    if count > MAX_GENESIS_CHAIN_HEADERS {
        return Err("Bitcoin genesis proof exceeds the maximum of 576 headers");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAINNET_GENESIS_UNIX, VerifiableGenesisBeacon};

    const G: u64 = MAINNET_GENESIS_UNIX;
    /// Three hours into 2027: late enough for a crossing block and six confirmations.
    const NOW: u64 = G + 3 * 3_600;
    /// Easy limits so a synthetic header takes a few hundred hashes.
    const TEST_RULES: BitcoinHeaderRules = BitcoinHeaderRules {
        pow_limit_bits: 0x207f_ffff,
        min_zero_bits: 0,
    };
    /// The synthetic chain's starting target: 256 times harder than nothing, well below the
    /// test limit so a retarget can move it both ways.
    const TEST_BITS: u32 = 0x2000_ffff;
    /// A height in the middle of a retarget period.
    const MID_PERIOD_HEIGHT: u32 = 480 * BITCOIN_RETARGET_INTERVAL + 500;

    /// A block time `offset` seconds from the genesis time.
    fn t(offset: i64) -> u32 {
        (G as i64 + offset) as u32
    }

    /// A checkpoint dated a day before genesis, 500 blocks into its retarget period.
    fn test_checkpoint(tag: u8) -> BitcoinCheckpoint {
        BitcoinCheckpoint::mine_for_test(
            MID_PERIOD_HEIGHT,
            t(-86_400),
            t(-86_400 - 500 * 600),
            TEST_BITS,
            0,
            tag,
        )
    }

    /// Six block times, ten minutes apart, starting `first` seconds from genesis.
    fn confirmations(first: i64) -> Vec<u32> {
        (0..GENESIS_CROSSING_CONFIRMATIONS as i64)
            .map(|i| t(first + 600 * i))
            .collect()
    }

    fn block_hash(header: &[u8; 80]) -> Hash32 {
        let mut hash_be = bitcoin_sha256d(header);
        hash_be.reverse();
        Hash32::from_bytes(hash_be)
    }

    fn verify(
        proof: &BitcoinGenesisChainProof,
        checkpoint: &BitcoinCheckpoint,
    ) -> Result<GenesisCrossing, &'static str> {
        proof.verify_from_checkpoint(checkpoint, &TEST_RULES, G, NOW)
    }

    fn seed(proof: &BitcoinGenesisChainProof, checkpoint: &BitcoinCheckpoint) -> Hash32 {
        VerifiableGenesisBeacon::from_bitcoin_header_chain(NOW, proof, checkpoint, &TEST_RULES)
            .expect("proof verifies")
            .0
            .derive_epoch0_seed()
    }

    /// The release is not ready for Mainnet until the real checkpoint is pinned. This test
    /// fails until then, on purpose, and afterwards checks the pinned value.
    ///
    /// It is a Mainnet readiness gate, not an everyday test: the block it needs only exists a
    /// day or two before genesis. Ordinary CI runs it as a warning; the release workflow runs it
    /// with `--ignored` and refuses to publish a Mainnet release while it fails.
    #[test]
    #[ignore = "mainnet readiness gate: run with --ignored (release.yml enforces it)"]
    fn mainnet_bitcoin_genesis_checkpoint_is_pinned() {
        let Some(checkpoint) = MAINNET_BTC_GENESIS_CHECKPOINT else {
            panic!(
                "MAINNET_BTC_GENESIS_CHECKPOINT is not pinned: this build can never unlock Mainnet \
                 Epoch 0. Pin a Bitcoin block 24 to 48 hours older than {} in \
                 crates/xcr-consensus/src/btc_genesis.rs before the final readiness release \
                 (docs/RELEASE_AND_OPERATIONS.md, \"Pinning the Bitcoin genesis checkpoint\").",
                crate::MAINNET_GENESIS_ISO8601
            );
        };
        checkpoint
            .check(&BITCOIN_MAINNET_HEADER_RULES, G)
            .expect("the pinned checkpoint must be a valid Bitcoin Mainnet header");
        let lead = G - u64::from(checkpoint.time());
        assert!(
            (MAINNET_CHECKPOINT_MIN_LEAD_SECS..=MAINNET_CHECKPOINT_MAX_LEAD_SECS).contains(&lead),
            "the pinned checkpoint is dated {lead}s before genesis; it must be between 12 and 72 hours before"
        );
    }

    /// Whatever the state of the pin, Mainnet never accepts a chain built on some other
    /// checkpoint or at an easy target, and never before the genesis time.
    #[test]
    fn mainnet_verifier_fails_closed() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-600), t(60)];
        times.extend(confirmations(600));
        let proof = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        assert!(verify(&proof, &cp).is_ok());

        let refused = verify_mainnet_genesis_chain(&proof, NOW).unwrap_err();
        if MAINNET_BTC_GENESIS_CHECKPOINT.is_none() {
            assert!(refused.contains("no pinned Bitcoin genesis checkpoint"));
        }
        assert!(VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(NOW, &proof).is_err());
        assert!(verify_mainnet_genesis_chain(&proof, G - 1).is_err());

        // The parameterised verifier also refuses to run before the genesis time.
        assert!(
            VerifiableGenesisBeacon::from_bitcoin_header_chain(G - 1, &proof, &cp, &TEST_RULES)
                .is_err()
        );
    }

    /// After launch a release can record the block the network started from; a later node then
    /// refuses even a fully valid branch that selects another block.
    #[test]
    fn recorded_crossing_block_refuses_any_other() {
        let cp = test_checkpoint(1);
        let common = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &[t(-600)], 2);
        let mut times = vec![t(60)];
        times.extend(confirmations(660));
        let [real, private_branch] = [0xa0, 0xb0].map(|tag| {
            let proof = BitcoinGenesisChainProof::mine_onto_for_test(
                &cp,
                &TEST_RULES,
                &common.headers,
                &times,
                tag,
            );
            verify(&proof, &cp).unwrap()
        });
        assert_ne!(real.block_hash, private_branch.block_hash);

        assert!(check_recorded_crossing(&real, None).is_ok());
        assert!(check_recorded_crossing(&private_branch, None).is_ok());
        assert!(check_recorded_crossing(&real, Some(&real.block_hash)).is_ok());
        assert_eq!(
            check_recorded_crossing(&private_branch, Some(&real.block_hash)),
            Err("Bitcoin header chain selects a different block than the one Mainnet started from")
        );

        // Recorded only after launch: a recorded block needs a pinned checkpoint to be reached.
        assert!(MAINNET_BTC_GENESIS_CROSSING.is_none() || MAINNET_BTC_GENESIS_CHECKPOINT.is_some());
    }

    #[test]
    fn retarget_matches_bitcoin_history() {
        // The four cases Bitcoin Core tests its own retarget with (`src/test/pow_tests.cpp`).
        // Block 32,255 -> 32,256, the first retarget that changed the target:
        assert_eq!(
            bitcoin_next_work_required(
                0x1d00_ffff,
                1_261_130_161,
                1_262_152_739,
                BITCOIN_MAINNET_POW_LIMIT_BITS
            ),
            Some(0x1d00_d86a)
        );
        // Block 2,015 -> 2,016: a slow first period cannot go above the limit.
        assert_eq!(
            bitcoin_next_work_required(
                0x1d00_ffff,
                1_231_006_505,
                1_233_061_996,
                BITCOIN_MAINNET_POW_LIMIT_BITS
            ),
            Some(0x1d00_ffff)
        );
        // A period faster than half a week moves the target by at most a factor of four.
        assert_eq!(
            bitcoin_next_work_required(
                0x1c05_a3f4,
                1_279_008_237,
                1_279_297_671,
                BITCOIN_MAINNET_POW_LIMIT_BITS
            ),
            Some(0x1c01_68fd)
        );
        // A period slower than eight weeks likewise.
        assert_eq!(
            bitcoin_next_work_required(
                0x1c38_7f6f,
                1_263_163_443,
                1_269_211_443,
                BITCOIN_MAINNET_POW_LIMIT_BITS
            ),
            Some(0x1d00_e1fd)
        );
        // A last block dated before the first counts as the fastest allowed period.
        assert_eq!(
            bitcoin_next_work_required(
                0x1c05_a3f4,
                1_279_297_671,
                1_279_008_237,
                BITCOIN_MAINNET_POW_LIMIT_BITS
            ),
            Some(0x1c01_68fd)
        );
        // An unusable previous target or limit gives no answer.
        assert_eq!(
            bitcoin_next_work_required(0, 0, 1, BITCOIN_MAINNET_POW_LIMIT_BITS),
            None
        );
        assert_eq!(bitcoin_next_work_required(0x1d00_ffff, 0, 1, 0), None);

        // Compact form survives a round trip, including the sign-bit shift.
        for bits in [
            0x1d00_ffff,
            0x1d00_d86a,
            0x1c01_68fd,
            0x1702_3c0a,
            0x207f_ffff,
            0x0300_ffff,
        ] {
            let target = expand_bitcoin_compact_target(bits).unwrap();
            assert_eq!(compact_from_bitcoin_target(&target), bits, "{bits:#x}");
        }
        assert_eq!(compact_from_bitcoin_target(&[0u8; 32]), 0);
    }

    #[test]
    fn honest_chain_selects_first_block_at_or_after_genesis() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-1_800), t(-600), t(0), t(700)];
        times.extend(confirmations(1_300));
        times.truncate(3 + GENESIS_CROSSING_CONFIRMATIONS);
        let proof = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);

        let crossing = verify(&proof, &cp).unwrap();
        assert_eq!(crossing.index, 2, "a block dated exactly at genesis counts");
        assert_eq!(crossing.height, MID_PERIOD_HEIGHT + 3);
        assert_eq!(crossing.time, t(0));
        assert_eq!(crossing.block_hash, block_hash(&proof.headers[2]));

        // The beacon carries that block and nothing else decides the seed.
        let (beacon, same) =
            VerifiableGenesisBeacon::from_bitcoin_header_chain(NOW, &proof, &cp, &TEST_RULES)
                .unwrap();
        assert_eq!(same, crossing);
        assert_eq!(beacon.external_randomness_hex, crossing.block_hash.to_hex());
        assert_eq!(beacon.launch_timestamp_unix, G);
        let mut other_memo = beacon.clone();
        other_memo.public_headline = "A different local memo".to_owned();
        assert_eq!(beacon.derive_epoch0_seed(), other_memo.derive_epoch0_seed());

        // Wire round trip.
        let raw = proof.to_bytes();
        assert_eq!(raw.len(), proof.len() * BITCOIN_HEADER_BYTES);
        assert_eq!(
            BitcoinGenesisChainProof::from_bytes(&raw).as_ref(),
            Some(&proof)
        );
        assert!(!proof.is_empty());
    }

    /// Audit XCR-09 (a): block times 23:56, 00:02, 23:59, 00:08 hold two "parent before
    /// midnight, child after" pairs on one chain. The old two-header proof accepted either, so
    /// two nodes could start `Epoch 0` from different blocks.
    #[test]
    fn unsorted_block_times_give_one_crossing_block() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-240), t(120), t(-60), t(480)];
        times.extend(confirmations(1_080));
        let chain = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        let h = &chain.headers;

        // Both pairs straddle the genesis time, which is all the old rule asked.
        for (parent, child) in [(0, 1), (2, 3)] {
            assert!(u64::from(bitcoin_header_time(&h[parent])) < G);
            assert!(u64::from(bitcoin_header_time(&h[child])) >= G);
            assert_eq!(h[child][4..36], bitcoin_sha256d(&h[parent]));
        }

        // Now there is one answer: the lower of the two, however much of the chain is shown.
        let first = block_hash(&h[1]);
        let shortest = BitcoinGenesisChainProof::new(h[..8].to_vec()).unwrap();
        assert_eq!(verify(&shortest, &cp).unwrap().block_hash, first);
        assert_eq!(verify(&chain, &cp).unwrap().block_hash, first);
        assert_eq!(verify(&chain, &cp).unwrap().index, 1);
        assert_eq!(seed(&shortest, &cp), seed(&chain, &cp));

        // The second pair cannot be presented on its own in any form.
        let mut pair = Vec::new();
        pair.extend_from_slice(&h[2]);
        pair.extend_from_slice(&h[3]);
        assert!(
            BitcoinGenesisChainProof::from_bytes(&pair).is_none(),
            "a 160-byte header pair is not a proof any more"
        );
        let from_second_pair = BitcoinGenesisChainProof {
            headers: h[2..].to_vec(),
        };
        assert_eq!(
            verify(&from_second_pair, &cp),
            Err("Bitcoin header chain does not start at the pinned checkpoint")
        );
        // Nor does stopping before the second pair's child is buried change the answer.
        let before_burial = BitcoinGenesisChainProof {
            headers: h[..9].to_vec(),
        };
        assert_eq!(verify(&before_burial, &cp).unwrap().block_hash, first);
    }

    /// Audit XCR-09 (b): two miners find a block at the crossing height. Each block is valid on
    /// its own, and the old proof took whichever a node heard of first.
    #[test]
    fn competing_block_at_crossing_height_cannot_be_proven() {
        let cp = test_checkpoint(1);
        let common =
            BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &[t(-1_200), t(-300)], 2);

        // Branch A is the one Bitcoin kept: its block at the crossing height gets built on.
        let mut a_times = vec![t(60)];
        a_times.extend(confirmations(660));
        let branch_a = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &TEST_RULES,
            &common.headers,
            &a_times,
            0xa0,
        );
        let kept = verify(&branch_a, &cp).unwrap();
        assert_eq!(kept.index, 2);
        assert_eq!(kept.block_hash, block_hash(&branch_a.headers[2]));

        // Block B lost the race. With anything short of six blocks on top it proves nothing.
        for built_on_b in 0..GENESIS_CROSSING_CONFIRMATIONS {
            let mut b_times = vec![t(90)];
            b_times.extend(confirmations(690).into_iter().take(built_on_b));
            let branch_b = BitcoinGenesisChainProof::mine_onto_for_test(
                &cp,
                &TEST_RULES,
                &common.headers,
                &b_times,
                0xb0,
            );
            assert_ne!(branch_b.headers[2], branch_a.headers[2]);
            assert!(verify(&branch_b, &cp).is_err(), "{built_on_b} blocks on B");
            if branch_b.len() >= MIN_GENESIS_CHAIN_HEADERS {
                assert_eq!(
                    verify(&branch_b, &cp),
                    Err("the first Bitcoin block at or after genesis needs 6 confirmations")
                );
            }
        }

        // The same holds when the losing block is dated before midnight, which would move the
        // crossing one block up on its branch.
        let early_b = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &TEST_RULES,
            &common.headers,
            &[
                t(-10),
                t(200),
                t(800),
                t(1_400),
                t(2_000),
                t(2_600),
                t(3_200),
            ],
            0xb1,
        );
        assert_eq!(
            verify(&early_b, &cp),
            Err("the first Bitcoin block at or after genesis needs 6 confirmations")
        );

        // A race further up, after the crossing block is settled, changes the tip but not the
        // answer: proofs with different tips and lengths agree, and reduce to the same bytes.
        let mut tip_times = confirmations(4_300);
        tip_times.truncate(3);
        let [tip_one, tip_two] = [0xa1, 0xa2].map(|tag| {
            BitcoinGenesisChainProof::mine_onto_for_test(
                &cp,
                &TEST_RULES,
                &branch_a.headers,
                &tip_times,
                tag,
            )
        });
        assert_ne!(tip_one.headers.last(), tip_two.headers.last());
        for longer in [&tip_one, &tip_two] {
            assert_eq!(verify(longer, &cp).unwrap(), kept);
            assert_eq!(seed(longer, &cp), seed(&branch_a, &cp));
            assert_eq!(longer.canonical(&kept), branch_a);
        }
        // Even a race among the confirmations themselves leaves the crossing block alone.
        let race_in_confirmations = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &TEST_RULES,
            &branch_a.headers[..8],
            &tip_times,
            0xa3,
        );
        assert_eq!(verify(&race_in_confirmations, &cp).unwrap(), kept);
        assert_eq!(seed(&race_in_confirmations, &cp), seed(&branch_a, &cp));

        // The only way to a different answer is to out-mine Bitcoin for seven blocks in a row
        // below the settled crossing block: the security assumption, stated as a test.
        let mut deep_times = vec![t(90)];
        deep_times.extend(confirmations(690));
        let deep_reorg = BitcoinGenesisChainProof::mine_onto_for_test(
            &cp,
            &TEST_RULES,
            &common.headers,
            &deep_times,
            0xb0,
        );
        assert_ne!(
            verify(&deep_reorg, &cp).unwrap().block_hash,
            kept.block_hash
        );
    }

    #[test]
    fn too_few_confirmations_or_no_crossing_is_rejected() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-1_800), t(-1_200), t(-600), t(30)];
        times.extend(confirmations(630));
        let full = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        assert_eq!(verify(&full, &cp).unwrap().index, 3);
        assert_eq!(full.canonical(&verify(&full, &cp).unwrap()), full);

        for confirmations_shown in 0..GENESIS_CROSSING_CONFIRMATIONS {
            let short = BitcoinGenesisChainProof {
                headers: full.headers[..4 + confirmations_shown].to_vec(),
            };
            assert!(verify(&short, &cp).is_err(), "{confirmations_shown} shown");
        }
        let five = BitcoinGenesisChainProof {
            headers: full.headers[..9].to_vec(),
        };
        assert_eq!(
            verify(&five, &cp),
            Err("the first Bitcoin block at or after genesis needs 6 confirmations")
        );

        // A chain that has not reached the genesis time yet proves nothing.
        let before: Vec<u32> = (0..8).map(|i| t(-6_000 + 600 * i)).collect();
        let not_yet = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &before, 3);
        assert_eq!(
            verify(&not_yet, &cp),
            Err("Bitcoin header chain has no block at or after the genesis time yet")
        );
    }

    #[test]
    fn broken_links_are_rejected() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-600), t(30)];
        times.extend(confirmations(630));
        let good = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        assert!(verify(&good, &cp).is_ok());

        // A header that names a different parent.
        for at in 1..good.len() {
            let mut broken = good.clone();
            broken.headers[at][10] ^= 0x01;
            assert_eq!(
                verify(&broken, &cp),
                Err("Bitcoin header prev_block_hash does not match the header before it"),
                "header {at}"
            );
        }
        // A header whose own contents changed no longer matches what its child names (or, for
        // the last one, most likely misses its target).
        for at in 0..good.len() - 1 {
            let mut broken = good.clone();
            broken.headers[at][40] ^= 0x01;
            assert!(verify(&broken, &cp).is_err(), "header {at}");
        }
        // Headers out of order, or with one left out.
        let mut swapped = good.clone();
        swapped.headers.swap(3, 4);
        assert!(verify(&swapped, &cp).is_err());
        let mut extra = good.clone();
        extra.headers.push(good.headers[7]);
        let mut gap = extra.clone();
        gap.headers.remove(4);
        assert!(verify(&gap, &cp).is_err());
        // A stray header after a complete proof spoils it too: everything shown is checked.
        assert!(verify(&extra, &cp).is_err());
    }

    #[test]
    fn chain_must_start_at_the_pinned_checkpoint() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-1_200), t(-600), t(30)];
        times.extend(confirmations(630));
        let good = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        assert!(verify(&good, &cp).is_ok());

        // The same headers under any other checkpoint.
        let other_cp = test_checkpoint(9);
        assert_ne!(other_cp.block_hash(), cp.block_hash());
        assert_eq!(
            verify(&good, &other_cp),
            Err("Bitcoin header chain does not start at the pinned checkpoint")
        );
        // A chain that starts one block above the checkpoint.
        let skipped = BitcoinGenesisChainProof {
            headers: good.headers[1..].to_vec(),
        };
        assert_eq!(
            verify(&skipped, &cp),
            Err("Bitcoin header chain does not start at the pinned checkpoint")
        );
        // A chain that starts with the checkpoint header itself.
        let mut with_cp = vec![cp.header];
        with_cp.extend_from_slice(&good.headers);
        assert!(verify(&BitcoinGenesisChainProof { headers: with_cp }, &cp).is_err());
    }

    /// A header is only worth the work Bitcoin demanded of it. A chain mined at a target its
    /// author picked is refused even though every header meets the target it states.
    #[test]
    fn attacker_chosen_target_is_rejected() {
        let cp = test_checkpoint(1);
        let honest_prefix =
            BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &[t(-600)], 2);

        for wrong_bits in [TEST_RULES.pow_limit_bits, 0x2000_fffe, 0x1f7f_ff80] {
            let mut headers = honest_prefix.headers.clone();
            let mut times = vec![t(30)];
            times.extend(confirmations(630));
            for time in times {
                let prev = bitcoin_sha256d(headers.last().unwrap());
                headers.push(mine_bitcoin_header_for_test(prev, time, wrong_bits, 0, 7));
            }
            let forged = BitcoinGenesisChainProof { headers };
            // Every header is internally consistent and correctly linked ...
            for pair in forged.headers.windows(2) {
                assert!(verify_bitcoin_header_pow(&pair[1], 0).is_ok());
                assert_eq!(pair[1][4..36], bitcoin_sha256d(&pair[0]));
            }
            // ... and the chain is still refused, harder-than-required targets included.
            assert_eq!(
                verify(&forged, &cp),
                Err("Bitcoin header nBits is not the target Bitcoin requires at its height"),
                "{wrong_bits:#x}"
            );
        }

        // A header that claims the right target without meeting it.
        let mut times = vec![t(-600), t(30)];
        times.extend(confirmations(630));
        let good = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        let mut unmined = good.clone();
        let last = unmined.headers.len() - 1;
        let target = expand_bitcoin_compact_target(TEST_BITS).unwrap();
        for nonce in 0..=u32::MAX {
            unmined.headers[last][76..80].copy_from_slice(&nonce.to_le_bytes());
            let mut hash_be = bitcoin_sha256d(&unmined.headers[last]);
            hash_be.reverse();
            if hash_be > target {
                break;
            }
        }
        assert_eq!(
            verify(&unmined, &cp),
            Err("Bitcoin header SHA-256d exceeds its nBits PoW target")
        );

        // The zero-bit floor applies on top of the target.
        let strict = BitcoinHeaderRules {
            min_zero_bits: 60,
            ..TEST_RULES
        };
        assert!(good.verify_from_checkpoint(&cp, &strict, G, NOW).is_err());
    }

    /// A checkpoint three blocks before the end of a retarget period: the proof crosses the
    /// boundary, and the block at the boundary must carry the recomputed target.
    fn checkpoint_before_boundary(period_secs: i64) -> BitcoinCheckpoint {
        // The period's last block is the proof's second header, dated `t(-2_400)`.
        BitcoinCheckpoint::mine_for_test(
            481 * BITCOIN_RETARGET_INTERVAL - 3,
            t(-6 * 3_600),
            t(-2_400 - period_secs),
            TEST_BITS,
            0,
            1,
        )
    }

    fn times_across_boundary() -> Vec<u32> {
        // Two blocks end the period, the third opens the next one, the fifth crosses genesis.
        let mut times = vec![t(-3_000), t(-2_400), t(-1_800), t(-600), t(30)];
        times.extend(confirmations(630));
        times
    }

    #[test]
    fn retarget_boundary_inside_the_proof_is_enforced() {
        const WEEK: i64 = 7 * 24 * 3_600;
        // A one-week period halves the target; a four-week period doubles it.
        for (period_secs, new_bits) in [(WEEK, 0x1f7f_ff80u32), (4 * WEEK, 0x2001_fffe)] {
            let cp = checkpoint_before_boundary(period_secs);
            let times = times_across_boundary();
            let good = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
            let bits: Vec<u32> = good.headers.iter().map(bitcoin_header_bits).collect();
            assert_eq!(bits[..2], [TEST_BITS, TEST_BITS]);
            assert!(bits[2..].iter().all(|&b| b == new_bits), "{bits:x?}");
            let crossing = verify(&good, &cp).unwrap();
            assert_eq!(crossing.index, 4);
            assert_eq!(crossing.height, 481 * BITCOIN_RETARGET_INTERVAL + 2);

            // Keeping the old target past the boundary is refused, whether that is easier
            // (after a fast period) or harder (after a slow one) than the new target.
            let mut headers = good.headers[..2].to_vec();
            for &time in &times[2..] {
                let prev = bitcoin_sha256d(headers.last().unwrap());
                headers.push(mine_bitcoin_header_for_test(prev, time, TEST_BITS, 0, 7));
            }
            assert_eq!(
                verify(&BitcoinGenesisChainProof { headers }, &cp),
                Err("Bitcoin header nBits is not the target Bitcoin requires at its height")
            );

            // Switching to the new target one block early or one block late is refused too.
            for switch_at in [1usize, 3] {
                let mut headers = good.headers[..switch_at.min(2)].to_vec();
                for (i, &time) in times.iter().enumerate().skip(headers.len()) {
                    let bits = if i >= switch_at { new_bits } else { TEST_BITS };
                    let prev = bitcoin_sha256d(headers.last().unwrap());
                    headers.push(mine_bitcoin_header_for_test(prev, time, bits, 0, 7));
                }
                assert_eq!(
                    verify(&BitcoinGenesisChainProof { headers }, &cp),
                    Err("Bitcoin header nBits is not the target Bitcoin requires at its height"),
                    "switch at {switch_at}"
                );
            }

            // The pinned period start is what fixes the new target: with a different value the
            // same honest chain is refused rather than accepted at another difficulty.
            let mut wrong_start = cp;
            wrong_start.period_start_time -= 86_400;
            assert_eq!(
                verify(&good, &wrong_start),
                Err("Bitcoin header nBits is not the target Bitcoin requires at its height")
            );
        }

        // An attacker cannot buy an easier target by post-dating the period's last block: the
        // target moves by at most a factor of four, and a time more than two hours ahead of the
        // verifier's clock is refused outright.
        let cp = checkpoint_before_boundary(2 * WEEK);
        let far_future = (NOW + 60 * 24 * 3_600) as u32;
        let stretched = BitcoinGenesisChainProof::mine_for_test(
            &cp,
            &TEST_RULES,
            &[
                t(-3_000),
                far_future,
                t(30),
                t(600),
                t(1_200),
                t(1_800),
                t(2_400),
                t(3_000),
                t(3_600),
            ],
            7,
        );
        assert_eq!(bitcoin_header_bits(&stretched.headers[2]), 0x2003_fffc);
        assert_eq!(
            verify(&stretched, &cp),
            Err("Bitcoin header is dated more than 2 hours ahead of this node's clock")
        );
    }

    #[test]
    fn checkpoint_on_either_edge_of_a_retarget_period() {
        const WEEK: i64 = 7 * 24 * 3_600;
        let mut times = vec![t(-1_200), t(-600), t(30)];
        times.extend(confirmations(630));

        // The checkpoint is the last block of its period: the very first header retargets, from
        // the checkpoint's own time and the pinned period start.
        let last_of_period = BitcoinCheckpoint::mine_for_test(
            481 * BITCOIN_RETARGET_INTERVAL - 1,
            t(-6 * 3_600),
            t(-6 * 3_600 - WEEK),
            TEST_BITS,
            0,
            1,
        );
        let proof =
            BitcoinGenesisChainProof::mine_for_test(&last_of_period, &TEST_RULES, &times, 2);
        assert!(
            proof
                .headers
                .iter()
                .all(|h| bitcoin_header_bits(h) == 0x1f7f_ff80)
        );
        assert_eq!(verify(&proof, &last_of_period).unwrap().index, 2);

        // The checkpoint opens a period: its own time is the period start, and nothing in a
        // proof of permitted length reaches the next boundary.
        let first_of_period = BitcoinCheckpoint::mine_for_test(
            481 * BITCOIN_RETARGET_INTERVAL,
            t(-6 * 3_600),
            t(-6 * 3_600),
            TEST_BITS,
            0,
            1,
        );
        let proof =
            BitcoinGenesisChainProof::mine_for_test(&first_of_period, &TEST_RULES, &times, 2);
        assert!(
            proof
                .headers
                .iter()
                .all(|h| bitcoin_header_bits(h) == TEST_BITS)
        );
        assert_eq!(verify(&proof, &first_of_period).unwrap().index, 2);
        let mut inconsistent = first_of_period;
        inconsistent.period_start_time -= 1;
        assert!(verify(&proof, &inconsistent).is_err());
    }

    #[test]
    fn checkpoint_is_checked_before_any_proof() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-600), t(30)];
        times.extend(confirmations(630));
        let good = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        assert!(cp.check(&TEST_RULES, G).is_ok());

        // Dated too close to genesis (an earlier block could already be dated past it).
        let late = BitcoinCheckpoint::mine_for_test(
            MID_PERIOD_HEIGHT,
            t(-7_200),
            t(-7_200 - 300_000),
            TEST_BITS,
            0,
            1,
        );
        assert_eq!(
            late.check(&TEST_RULES, G),
            Err("Bitcoin checkpoint must be dated more than 2 hours before genesis")
        );
        // A mistyped header no longer meets its target.
        let mut typo = cp;
        let target = expand_bitcoin_compact_target(TEST_BITS).unwrap();
        for nonce in 0..=u32::MAX {
            typo.header[76..80].copy_from_slice(&nonce.to_le_bytes());
            let mut hash_be = bitcoin_sha256d(&typo.header);
            hash_be.reverse();
            if hash_be > target {
                break;
            }
        }
        assert_eq!(
            verify(&good, &typo),
            Err("Bitcoin checkpoint header fails its own proof of work")
        );
        // A target easier than the limit, or a period start that cannot be right.
        let mainnet_rules_refuse = cp.check(&BITCOIN_MAINNET_HEADER_RULES, G);
        assert_eq!(
            mainnet_rules_refuse,
            Err("Bitcoin checkpoint target is easier than the proof-of-work limit")
        );
        let mut bad_period = cp;
        bad_period.period_start_time = cp.time() + 3 * 3_600;
        assert!(bad_period.check(&TEST_RULES, G).is_err());
        bad_period.period_start_time = cp.time() - (9 * 7 * 24 * 3_600);
        assert!(bad_period.check(&TEST_RULES, G).is_err());

        // The hex constructor used for the pinned constant reads the same header back.
        const HEX: &str = "0000002000000000000000000000000000000000000000000000000000000000000000001111111111111111111111111111111111111111111111111111111111111111807e706bffff002039300000";
        const FROM_HEX: BitcoinCheckpoint = BitcoinCheckpoint::from_header_hex(7, HEX, 9);
        assert_eq!(FROM_HEX.height, 7);
        assert_eq!(FROM_HEX.period_start_time, 9);
        assert_eq!(xcr_types::hex_encode(&FROM_HEX.header), HEX);
        assert_eq!(FROM_HEX.bits(), TEST_BITS);
        assert_eq!(FROM_HEX.time(), 0x6b70_7e80);
        let mut display = bitcoin_sha256d(&FROM_HEX.header);
        display.reverse();
        assert_eq!(FROM_HEX.block_hash(), Hash32::from_bytes(display));
        const HASH: Hash32 = bitcoin_block_hash_from_hex(
            "00000000000000000002A7C4c1e48d76c5a37902165a270156b7a8d72728a054",
        );
        assert_eq!(
            HASH.to_hex(),
            "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"
        );
    }

    #[test]
    fn proof_size_is_bounded() {
        assert_eq!(MIN_GENESIS_CHAIN_HEADERS, 7);
        assert_eq!(MAX_GENESIS_CHAIN_HEADERS * BITCOIN_HEADER_BYTES, 46_080);
        let cp = test_checkpoint(1);

        // Parsing: whole headers only, between the minimum and the maximum.
        for len in [0usize, 80, 160, 6 * 80, 7 * 80 - 1, 7 * 80 + 1] {
            assert!(
                BitcoinGenesisChainProof::from_bytes(&vec![0u8; len]).is_none(),
                "{len} bytes"
            );
        }
        assert!(BitcoinGenesisChainProof::from_bytes(&vec![0u8; 7 * 80]).is_some());
        assert!(
            BitcoinGenesisChainProof::from_bytes(&vec![0u8; MAX_GENESIS_CHAIN_HEADERS * 80])
                .is_some()
        );
        assert!(
            BitcoinGenesisChainProof::from_bytes(&vec![0u8; (MAX_GENESIS_CHAIN_HEADERS + 1) * 80])
                .is_none()
        );
        assert!(BitcoinGenesisChainProof::new(vec![[0u8; 80]; 6]).is_err());
        assert!(
            BitcoinGenesisChainProof::new(vec![[0u8; 80]; MAX_GENESIS_CHAIN_HEADERS + 1]).is_err()
        );

        // Verifying: a hand-built proof of the wrong size is refused before any hashing.
        let too_long = BitcoinGenesisChainProof {
            headers: vec![[0u8; 80]; MAX_GENESIS_CHAIN_HEADERS + 1],
        };
        assert_eq!(
            verify(&too_long, &cp),
            Err("Bitcoin genesis proof exceeds the maximum of 576 headers")
        );
        let too_short = BitcoinGenesisChainProof {
            headers: vec![[0u8; 80]; 2],
        };
        assert_eq!(
            verify(&too_short, &cp),
            Err(
                "Bitcoin genesis proof needs at least 7 headers: the crossing block and 6 confirmations"
            )
        );
        assert!(
            verify(
                &BitcoinGenesisChainProof {
                    headers: Vec::new()
                },
                &cp
            )
            .is_err()
        );

        // A proof of the largest size verifies, and gives the same block as its short form.
        let mut times = vec![t(-1_800), t(-1_200), t(-600), t(30)];
        times.extend((0..MAX_GENESIS_CHAIN_HEADERS as i64 - 4).map(|i| t(600 + 10 * i)));
        let longest = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        assert_eq!(longest.len(), MAX_GENESIS_CHAIN_HEADERS);
        let crossing = verify(&longest, &cp).unwrap();
        assert_eq!(crossing.index, 3);
        let canonical = longest.canonical(&crossing);
        assert_eq!(canonical.len(), 4 + GENESIS_CROSSING_CONFIRMATIONS);
        assert_eq!(verify(&canonical, &cp).unwrap(), crossing);
        assert_eq!(seed(&canonical, &cp), seed(&longest, &cp));
    }

    #[test]
    fn headers_dated_ahead_of_the_clock_are_rejected() {
        let cp = test_checkpoint(1);
        let mut times = vec![t(-600), t(30)];
        times.extend(confirmations(630));
        let last = times.len() - 1;
        times[last] = (NOW + BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS) as u32;
        let at_limit = BitcoinGenesisChainProof::mine_for_test(&cp, &TEST_RULES, &times, 2);
        assert!(verify(&at_limit, &cp).is_ok());
        assert_eq!(
            at_limit.verify_from_checkpoint(&cp, &TEST_RULES, G, NOW - 1),
            Err("Bitcoin header is dated more than 2 hours ahead of this node's clock")
        );
    }
}
