// SPDX-License-Identifier: Apache-2.0

//! Stage-5 **Verifiable Fair-Launch Genesis Ceremony (`VerifiableGenesisBeacon`)** and
//! **Autonomous Multi-Epoch Lifecycle Coordinator (`EpochLifecycleEngine`)**.
//!
//! Drives the continuous progression of Credits (`XCR`) from `Block 0` (`Supply == 0.000000 XCR`)
//! across PoNC Share-DAG epochs, dynamic micro-fee updates, closed-loop `70/15/15`
//! `SecurityEndurancePool` + `15%` fee-burn accounting, `>= 85%` compute governance, and the
//! deterministic **Option C `Phase 1 -> Phase 2` Global Cost-of-Living Basket crossover**.

use xcr_crypto::{PublicKey, domain_hash, sha256};
use xcr_ponc::{EpochSettlement, EpochShareDag};
use xcr_types::{
    Address, Amount, DynamicFeeController, EpochId, Hash32, MaturityMetrics, MonetaryPhase,
    SecurityEndurancePool,
};

use crate::{
    BasketObservation, MIN_MINT_COLLATERAL_BPS, QuorumCommittee, ReserveVaultEngine,
    UpgradeGovernanceEngine,
};

/// Canonical Mainnet `Epoch 0` Fair-Launch unlock timestamp:
/// **Friday, 1 January 2027 at `00:00:00 UTC` (`1,798,761,600` Unix seconds)** — New Year's Day 2027 (`∀` — "For All").
pub const MAINNET_GENESIS_UNIX: u64 = 1_798_761_600;

/// Human-readable ISO-8601 UTC target for the 1 January 2027 Mainnet Genesis window.
pub const MAINNET_GENESIS_ISO8601: &str = "2027-01-01T00:00:00Z";

/// Regions of the unprivileged initial introducer hints, in the same order as the address lists
/// below. In Credits 4.0 there are **no seed validators** — these are ordinary community nodes
/// used only for optional first-contact peer introductions (`PeerBook`) when `peers.txt`, LAN,
/// and DHT discovery have not yet populated a peer list.
pub const SEED_NODE_REGIONS: &[&str] = &[
    "North America (NYC-1)",
    "Europe (Frankfurt)",
    "Asia-Pacific (Singapore-1)",
    "North America (NYC-2)",
    "Asia-Pacific (Sydney)",
    "North America (NYC-3)",
    "Europe (Amsterdam)",
    "Asia-Pacific (Singapore-2)",
];

/// Optional initial Testnet introducer hints (port `9501`, zero consensus privilege).
pub const TESTNET_SEED_NODES: &[&str] = &[
    "162.243.166.102:9501",
    "167.71.138.246:9501",
    "139.59.229.45:9501",
    "167.172.203.11:9501",
    "170.64.216.240:9501",
    "167.172.162.134:9501",
    "104.248.153.45:9501",
    "178.128.238.106:9501",
];

/// Optional initial Mainnet introducer hints (port `9500`, zero consensus privilege).
pub const MAINNET_SEED_NODES: &[&str] = &[
    "162.243.166.102:9500",
    "167.71.138.246:9500",
    "139.59.229.45:9500",
    "167.172.203.11:9500",
    "170.64.216.240:9500",
    "167.172.162.134:9500",
    "104.248.153.45:9500",
    "178.128.238.106:9500",
];

/// Unprivileged bootstrap introducer aliases emphasizing zero-seed-validator architecture.
pub const BOOTSTRAP_INTRODUCER_HINTS_TESTNET: &[&str] = TESTNET_SEED_NODES;
pub const BOOTSTRAP_INTRODUCER_HINTS_MAINNET: &[&str] = MAINNET_SEED_NODES;

/// Minimum SHA-256d leading zero bits required on Mainnet Bitcoin Genesis Proof headers (`>= 2^68`
/// hashes per header; 2026 Bitcoin difficulty exceeds 75 zero bits, making forgery infeasible).
pub const MAINNET_BTC_HEADER_MIN_ZERO_BITS: u32 = 68;

/// Computes standard Bitcoin `SHA256d(header_80)` in internal byte order.
pub fn bitcoin_sha256d(header_80: &[u8; 80]) -> [u8; 32] {
    let first = sha256(header_80);
    sha256(&first)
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

/// Verifies a single 80-byte Bitcoin block header's `nBits` PoW target and minimum leading zero
/// floor, returning `(internal_sha256d, big_endian_block_hash)` on success.
pub fn verify_bitcoin_header_pow(
    header_80: &[u8; 80],
    min_leading_zero_bits: u32,
) -> Result<([u8; 32], Hash32), &'static str> {
    let bits = u32::from_le_bytes([header_80[72], header_80[73], header_80[74], header_80[75]]);
    let target_be =
        expand_bitcoin_compact_target(bits).ok_or("invalid Bitcoin nBits compact target")?;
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

/// Self-verifying 160-byte Bitcoin SPV Genesis Proof (`parent_header < target_unix <= child_header`).
///
/// Any laptop, phone, or peer on Earth can verify this proof mathematically with zero watcher
/// servers, zero trusted APIs, and zero operator keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitcoinGenesisProof {
    pub parent_header: [u8; 80],
    pub child_header: [u8; 80],
}

impl BitcoinGenesisProof {
    pub const WIRE_BYTES: usize = 160;

    pub fn to_bytes(&self) -> [u8; 160] {
        let mut out = [0u8; 160];
        out[..80].copy_from_slice(&self.parent_header);
        out[80..].copy_from_slice(&self.child_header);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let mut parent_header = [0u8; 80];
        let mut child_header = [0u8; 80];
        parent_header.copy_from_slice(&bytes[..80]);
        child_header.copy_from_slice(&bytes[80..]);
        Some(Self {
            parent_header,
            child_header,
        })
    }

    /// Verifies parent->child `SHA256d` linkage, boundary timestamps around `target_unix`, and
    /// PoW targets on both headers, returning the canonical big-endian child block `Hash32`.
    pub fn verify_at(
        &self,
        target_unix: u64,
        min_leading_zero_bits: u32,
    ) -> Result<Hash32, &'static str> {
        let (parent_internal, _) =
            verify_bitcoin_header_pow(&self.parent_header, min_leading_zero_bits)?;
        if self.child_header[4..36] != parent_internal {
            return Err("child Bitcoin header prev_block_hash does not match parent SHA-256d");
        }
        let parent_time = u32::from_le_bytes([
            self.parent_header[68],
            self.parent_header[69],
            self.parent_header[70],
            self.parent_header[71],
        ]) as u64;
        let child_time = u32::from_le_bytes([
            self.child_header[68],
            self.child_header[69],
            self.child_header[70],
            self.child_header[71],
        ]) as u64;
        if parent_time >= target_unix {
            return Err("parent Bitcoin block timestamp must strictly precede genesis timestamp");
        }
        if child_time < target_unix || child_time > target_unix.saturating_add(86_400) {
            return Err("child Bitcoin block timestamp must fall within [genesis, genesis + 24h]");
        }
        let (_, child_hash_be) =
            verify_bitcoin_header_pow(&self.child_header, min_leading_zero_bits)?;
        Ok(child_hash_be)
    }

    /// Deterministic test helper mining a valid low-difficulty 160-byte parent+child Bitcoin header
    /// pair straddling `target_unix` (`min_zero_bits <= 16`).
    pub fn mine_for_test(target_unix: u64, min_zero_bits: u32, tag: u8) -> Self {
        let bits: u32 = 0x207f_ffff; // Regtest-style generous nBits ceiling
        let mine_one = |prev_internal: [u8; 32], ts: u32, merkle_fill: u8| -> [u8; 80] {
            let mut hdr = [0u8; 80];
            hdr[..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
            hdr[4..36].copy_from_slice(&prev_internal);
            hdr[36..68].copy_from_slice(&[merkle_fill; 32]);
            hdr[68..72].copy_from_slice(&ts.to_le_bytes());
            hdr[72..76].copy_from_slice(&bits.to_le_bytes());
            for nonce in 0..=u32::MAX {
                hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
                if verify_bitcoin_header_pow(&hdr, min_zero_bits).is_ok() {
                    return hdr;
                }
            }
            unreachable!("test Bitcoin header PoW always converges for small min_zero_bits")
        };
        let parent_header = mine_one([tag; 32], (target_unix - 60) as u32, tag.wrapping_add(1));
        let parent_internal = bitcoin_sha256d(&parent_header);
        let child_header = mine_one(
            parent_internal,
            (target_unix + 15) as u32,
            tag.wrapping_add(2),
        );
        Self {
            parent_header,
            child_header,
        }
    }
}

/// Maximum number of 80-byte Bitcoin headers accepted in a [`BitcoinGenesisChainProof`]
/// (`144` blocks ≈ 24 hours of Bitcoin confirmations).
pub const MAX_GENESIS_CHAIN_HEADERS: usize = 144;

/// Multi-header Bitcoin SPV Genesis Chain Proof supporting `N >= 2` chained 80-byte headers
/// (`headers[0] -> headers[1] -> ... -> headers[N - 1]`) so nodes can verify multi-block
/// cumulative SHA-256d confirmation depth alongside 2-header [`BitcoinGenesisProof`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinGenesisChainProof {
    pub headers: Vec<[u8; 80]>,
}

impl BitcoinGenesisChainProof {
    pub fn new(headers: Vec<[u8; 80]>) -> Result<Self, &'static str> {
        if headers.len() < 2 {
            return Err("Bitcoin genesis chain proof requires at least 2 headers");
        }
        if headers.len() > MAX_GENESIS_CHAIN_HEADERS {
            return Err("Bitcoin genesis chain proof exceeds maximum header count");
        }
        Ok(Self { headers })
    }

    pub fn from_two_header_proof(proof: &BitcoinGenesisProof) -> Self {
        Self {
            headers: vec![proof.parent_header, proof.child_header],
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.headers.len() * 80);
        for hdr in &self.headers {
            out.extend_from_slice(hdr);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (chunks, rem) = bytes.as_chunks::<80>();
        if !rem.is_empty() || chunks.len() < 2 || chunks.len() > MAX_GENESIS_CHAIN_HEADERS {
            return None;
        }
        Some(Self {
            headers: chunks.to_vec(),
        })
    }

    /// Verifies PoW target + `min_zero_bits` floor on every header and unbroken `prev_block_hash`
    /// `SHA256d` linkage across all `N >= 2` headers, returning the canonical big-endian tip `Hash32`.
    pub fn verify_chain(&self, min_zero_bits: u32) -> Result<Hash32, &'static str> {
        if self.headers.len() < 2 {
            return Err("Bitcoin genesis chain proof requires at least 2 headers");
        }
        if self.headers.len() > MAX_GENESIS_CHAIN_HEADERS {
            return Err("Bitcoin genesis chain proof exceeds maximum header count");
        }
        let (mut prev_internal, mut tip_hash_be) =
            verify_bitcoin_header_pow(&self.headers[0], min_zero_bits)?;
        for hdr in &self.headers[1..] {
            if hdr[4..36] != prev_internal {
                return Err("Bitcoin header prev_block_hash does not match parent SHA-256d");
            }
            let (cur_internal, cur_hash_be) = verify_bitcoin_header_pow(hdr, min_zero_bits)?;
            prev_internal = cur_internal;
            tip_hash_be = cur_hash_be;
        }
        Ok(tip_hash_be)
    }

    /// Verifies the full `N >= 2` header chain AND checks that `headers[0]` strictly precedes
    /// `target_unix` while `headers[1]` falls within `[target_unix, target_unix + 24h]`, returning
    /// the canonical big-endian `Hash32` of the genesis boundary block (`headers[1]`).
    pub fn verify_chain_at(
        &self,
        target_unix: u64,
        min_zero_bits: u32,
    ) -> Result<Hash32, &'static str> {
        self.verify_chain(min_zero_bits)?;
        let parent_time = u32::from_le_bytes([
            self.headers[0][68],
            self.headers[0][69],
            self.headers[0][70],
            self.headers[0][71],
        ]) as u64;
        let anchor_time = u32::from_le_bytes([
            self.headers[1][68],
            self.headers[1][69],
            self.headers[1][70],
            self.headers[1][71],
        ]) as u64;
        if parent_time >= target_unix {
            return Err("parent Bitcoin block timestamp must strictly precede genesis timestamp");
        }
        if anchor_time < target_unix || anchor_time > target_unix.saturating_add(86_400) {
            return Err("child Bitcoin block timestamp must fall within [genesis, genesis + 24h]");
        }
        let (_, anchor_hash_be) = verify_bitcoin_header_pow(&self.headers[1], min_zero_bits)?;
        Ok(anchor_hash_be)
    }

    /// Deterministic test helper mining an `N`-header (`count >= 2`) Bitcoin chain straddling `target_unix`.
    pub fn mine_chain_for_test(
        target_unix: u64,
        count: usize,
        min_zero_bits: u32,
        tag: u8,
    ) -> Self {
        assert!(
            (2..=MAX_GENESIS_CHAIN_HEADERS).contains(&count),
            "chain header count must be in 2..=MAX_GENESIS_CHAIN_HEADERS"
        );
        let two = BitcoinGenesisProof::mine_for_test(target_unix, min_zero_bits, tag);
        let mut headers = Vec::with_capacity(count);
        headers.push(two.parent_header);
        headers.push(two.child_header);
        let bits: u32 = 0x207f_ffff;
        for step in 2..count {
            let prev_internal = bitcoin_sha256d(headers.last().unwrap());
            let ts = (target_unix + 15 + (step as u64) * 600) as u32;
            let mut hdr = [0u8; 80];
            hdr[..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
            hdr[4..36].copy_from_slice(&prev_internal);
            hdr[36..68].copy_from_slice(&[tag.wrapping_add(step as u8 + 1); 32]);
            hdr[68..72].copy_from_slice(&ts.to_le_bytes());
            hdr[72..76].copy_from_slice(&bits.to_le_bytes());
            let mut found = false;
            for nonce in 0..=u32::MAX {
                hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
                if verify_bitcoin_header_pow(&hdr, min_zero_bits).is_ok() {
                    found = true;
                    break;
                }
            }
            assert!(found, "test Bitcoin header PoW converges");
            headers.push(hdr);
        }
        Self { headers }
    }
}

/// Domain-separated network profiles isolating Testnet/Devnet test coins from Mainnet `XCR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkProfile {
    Mainnet,
    TestnetBeta,
    LocalDevnet,
}

impl NetworkProfile {
    /// Public seed nodes for this network; a local devnet has none.
    pub const fn seed_nodes(self) -> &'static [&'static str] {
        match self {
            Self::Mainnet => MAINNET_SEED_NODES,
            Self::TestnetBeta => TESTNET_SEED_NODES,
            Self::LocalDevnet => &[],
        }
    }

    pub const fn chain_id(self) -> &'static str {
        match self {
            Self::Mainnet => "xcr-mainnet-2027",
            Self::TestnetBeta => "xcr-testnet-beta-2027",
            Self::LocalDevnet => "xcr-devnet-local",
        }
    }

    /// Which run of this network a node is on. The practice network can be started again from
    /// epoch 0 when a release changes too much to upgrade it in place
    /// ([`PRACTICE_NETWORK_RUN`]); mainnet is only ever on its first run. A node refuses a data
    /// folder from another run.
    pub const fn run(self) -> u32 {
        match self {
            Self::TestnetBeta => PRACTICE_NETWORK_RUN,
            Self::Mainnet | Self::LocalDevnet => 1,
        }
    }
}

/// The practice network's current run. Run 2 started fresh with per-network wallet keys, the
/// Hello handshake, framed catch-up sync and reward-bound shares (`docs/UPGRADES.md`); run 1's
/// chain and balances were left behind. Run 3 started fresh without the original RingCT shielded
/// pool, whose transactions and state-root inputs were removed (`docs/QUANTUM_READINESS.md`
/// §6.7). Raise this only when the practice network restarts.
pub const PRACTICE_NETWORK_RUN: u32 = 3;

/// Pre-launch standby gate ensuring distributed Mainnet binaries cannot mine `Epoch 0` early.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenesisStandbyStatus {
    StandbyCountdown {
        target_unix: u64,
        seconds_remaining: u64,
    },
    AwaitingPublicBeacon {
        target_unix: u64,
    },
    ReadyToLaunch(VerifiableGenesisBeacon),
}

/// Publicly auditable Genesis ceremony anchor proving nobody could pre-mine Epoch 0 in secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiableGenesisBeacon {
    /// Publicly verifiable external randomness anchor (first Bitcoin block mined >= 2027-01-01T00:00:00Z).
    pub external_randomness_hex: String,
    /// Contemporaneous public timestamp headline proving non-retroactive seed generation.
    pub public_headline: String,
    /// UTC launch timestamp (`RFC 3339` or Unix seconds).
    pub launch_timestamp_unix: u64,
}

impl VerifiableGenesisBeacon {
    /// Evaluates whether the **1 January 2027 (`1,798,761,600` UTC)** launch window has arrived
    /// and whether the public external randomness beacon has been observed.
    pub fn evaluate_genesis_standby(
        current_unix_secs: u64,
        external_randomness_hex: Option<&str>,
        public_headline: Option<&str>,
    ) -> GenesisStandbyStatus {
        if current_unix_secs < MAINNET_GENESIS_UNIX {
            return GenesisStandbyStatus::StandbyCountdown {
                target_unix: MAINNET_GENESIS_UNIX,
                seconds_remaining: MAINNET_GENESIS_UNIX - current_unix_secs,
            };
        }
        match (
            external_randomness_hex
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            public_headline.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            (Some(rand_hex), Some(headline)) => {
                GenesisStandbyStatus::ReadyToLaunch(VerifiableGenesisBeacon {
                    external_randomness_hex: rand_hex.to_owned(),
                    public_headline: headline.to_owned(),
                    launch_timestamp_unix: MAINNET_GENESIS_UNIX,
                })
            }
            _ => GenesisStandbyStatus::AwaitingPublicBeacon {
                target_unix: MAINNET_GENESIS_UNIX,
            },
        }
    }
    /// Verifies a self-contained 160-byte [`BitcoinGenesisProof`] (`parent < MAINNET_GENESIS_UNIX <= child`)
    /// and constructs the canonical Mainnet [`VerifiableGenesisBeacon`].
    pub fn from_verified_bitcoin_proof(
        current_unix_secs: u64,
        proof: &BitcoinGenesisProof,
        min_leading_zero_bits: u32,
    ) -> Result<Self, &'static str> {
        if current_unix_secs < MAINNET_GENESIS_UNIX {
            return Err("Mainnet Genesis window (2027-01-01T00:00:00Z) has not opened yet");
        }
        let child_hash = proof.verify_at(MAINNET_GENESIS_UNIX, min_leading_zero_bits)?;
        let hex = child_hash.to_hex();
        let child_time = u32::from_le_bytes([
            proof.child_header[68],
            proof.child_header[69],
            proof.child_header[70],
            proof.child_header[71],
        ]);
        let headline = format!(
            "2027-01-01T00:00:00Z BTC {hex} (t={child_time}) — Credits (XCR) Serverless Fair Genesis"
        );
        Ok(Self {
            external_randomness_hex: hex,
            public_headline: headline,
            launch_timestamp_unix: MAINNET_GENESIS_UNIX,
        })
    }

    /// Deterministically derives the unpredictable `Epoch 0` PoNC VM seed strictly from the
    /// canonical lowercase external randomness anchor and launch timestamp (never from free-form
    /// `public_headline` text, so all peers verifying the same Bitcoin block derive bit-identical
    /// `epoch0_seed`s with zero coordination).
    pub fn derive_epoch0_seed(&self) -> Hash32 {
        let canonical_anchor = self.external_randomness_hex.trim().to_ascii_lowercase();
        domain_hash(
            "XCR.GENESIS.FAIR_LAUNCH_BEACON.V2",
            &[
                canonical_anchor.as_bytes(),
                &self.launch_timestamp_unix.to_le_bytes(),
            ],
        )
    }

    /// Audits that a network state satisfies the Constitutional Zero-Premine Fair Launch invariant.
    pub fn verify_zero_premine(&self, phase: &MonetaryPhase) -> bool {
        if self.external_randomness_hex.trim().is_empty() || self.public_headline.trim().is_empty()
        {
            return false;
        }
        matches!(
            phase,
            MonetaryPhase::Phase1Bootstrap {
                epoch: EpochId(0),
                circulating_supply,
                total_burned,
            } if circulating_supply.is_zero() && total_burned.is_zero()
        )
    }
}

/// Summary emitted when `EpochLifecycleEngine` closes epoch `E_k` and transitions to `E_{k+1}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochTransitionReport {
    pub closed_epoch: EpochId,
    pub next_epoch: EpochId,
    pub next_epoch_seed: Hash32,
    pub settlement: EpochSettlement,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub next_base_fee: Amount,
    pub phase2_just_unlocked: bool,
    pub active_phase: MonetaryPhase,
}

/// Autonomous multi-epoch protocol state coordinator managing Phase 1 -> Phase 2 evolution.
pub struct EpochLifecycleEngine {
    pub beacon: VerifiableGenesisBeacon,
    pub current_epoch: EpochId,
    pub current_epoch_seed: Hash32,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub endurance_pool: SecurityEndurancePool,
    pub governance: UpgradeGovernanceEngine,
    pub phase: MonetaryPhase,
    pub fee_controller: DynamicFeeController,
    pub reserve_engine: ReserveVaultEngine,
    pub active_committee: Option<QuorumCommittee>,
}

impl EpochLifecycleEngine {
    /// Initializes a brand-new network at `Epoch 0` with `0.000000 XCR` circulating supply.
    pub fn from_fair_genesis(beacon: VerifiableGenesisBeacon, initial_basket_micros: u64) -> Self {
        let current_epoch_seed = beacon.derive_epoch0_seed();
        let phase = MonetaryPhase::Phase1Bootstrap {
            epoch: EpochId(0),
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
        };
        assert!(
            beacon.verify_zero_premine(&phase),
            "Genesis beacon must contain non-empty public randomness and zero premine"
        );
        Self {
            beacon,
            current_epoch: EpochId(0),
            current_epoch_seed,
            circulating_supply: Amount::ZERO,
            total_burned: Amount::ZERO,
            endurance_pool: SecurityEndurancePool::new(),
            governance: UpgradeGovernanceEngine::new(),
            phase,
            fee_controller: DynamicFeeController::new_default(),
            reserve_engine: ReserveVaultEngine::new(initial_basket_micros),
            active_committee: None,
        }
    }

    /// Finalizes `share_dag` for `current_epoch`, distributes pool-free PoNC + `70%` fee +
    /// `SecurityEndurancePool` drip rewards, deposits `15%` into `endurance_pool`, burns `15%` of
    /// fees, updates dynamic base fees, elects the `E_{k+1}` committee, and triggers the
    /// irreversible **Phase 1 -> Phase 2 Global Basket crossover** once `metrics` mature.
    #[allow(clippy::too_many_arguments)]
    pub fn advance_epoch(
        &mut self,
        share_dag: &EpochShareDag,
        collected_epoch_fees: Amount,
        utilization_bps: u32,
        validator_directory: &[(Address, PublicKey, u16)],
        metrics: &MaturityMetrics,
        phase2_basket_obs: &[BasketObservation],
        phase2_market_price_micros: Option<u64>,
    ) -> EpochTransitionReport {
        assert_eq!(share_dag.epoch, self.current_epoch);

        let endurance_drip = self.endurance_pool.drip_for_epoch();
        let settlement =
            share_dag.settle_epoch_with_endurance(collected_epoch_fees, endurance_drip);
        self.endurance_pool.deposit(settlement.endurance_deposited);

        let total_share_weight: u64 = settlement.payouts.iter().map(|(_, _, w)| *w).sum();
        self.governance
            .on_epoch_finalized(self.current_epoch, total_share_weight, &[]);

        // Net supply change = `minted_emission - burned_fees` (since `70%` worker fees are recycled
        // from senders to workers, while `30%` is permanently destroyed!).
        self.circulating_supply = self
            .circulating_supply
            .saturating_add(settlement.minted_emission)
            .checked_sub(settlement.burned_fees)
            .unwrap_or(Amount::ZERO);
        self.total_burned = self.total_burned.saturating_add(settlement.burned_fees);

        self.fee_controller.on_window_utilization(utilization_bps);

        let closed_epoch = self.current_epoch;
        let next_epoch = EpochId(closed_epoch.0 + 1);
        let tips = share_dag.tip_ids(4);
        let mut tip_bytes = Vec::with_capacity(tips.len() * 32);
        for t in tips {
            tip_bytes.extend_from_slice(t.as_bytes());
        }
        let next_epoch_seed = domain_hash(
            "XCR.LIFECYCLE.NEXT_SEED.V1",
            &[
                self.current_epoch_seed.as_bytes(),
                &next_epoch.0.to_le_bytes(),
                &tip_bytes,
            ],
        );

        let committee =
            QuorumCommittee::elect_from_settlement(next_epoch, &settlement, validator_directory);
        let quorum_threshold = committee.quorum_threshold();
        self.active_committee = Some(committee);
        self.current_epoch = next_epoch;
        self.current_epoch_seed = next_epoch_seed;

        let was_unlocked = self.reserve_engine.phase2_unlocked;
        let now_unlocked = self.reserve_engine.try_unlock_phase2(metrics);
        let phase2_just_unlocked = !was_unlocked && now_unlocked;

        if now_unlocked {
            if !phase2_basket_obs.is_empty() {
                let _ = self.reserve_engine.oracle.update_from_quorum(
                    next_epoch,
                    phase2_basket_obs,
                    quorum_threshold,
                );
            }
            if let Some(mkt) = phase2_market_price_micros {
                let _ = self
                    .reserve_engine
                    .pid
                    .step(self.reserve_engine.oracle.basket_target_micros, mkt);
            }
            self.phase = MonetaryPhase::Phase2GlobalBasket {
                epoch: next_epoch,
                basket_index_micros: self.reserve_engine.oracle.basket_target_micros,
                min_collateral_ratio_bps: MIN_MINT_COLLATERAL_BPS,
            };
        } else {
            self.phase = MonetaryPhase::Phase1Bootstrap {
                epoch: next_epoch,
                circulating_supply: self.circulating_supply,
                total_burned: self.total_burned,
            };
        }

        EpochTransitionReport {
            closed_epoch,
            next_epoch,
            next_epoch_seed,
            settlement,
            circulating_supply: self.circulating_supply,
            total_burned: self.total_burned,
            next_base_fee: self.fee_controller.base_fee(),
            phase2_just_unlocked,
            active_phase: self.phase,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_ponc::{ComputeShare, PoncVmConfig};

    #[test]
    fn genesis_ceremony_multi_epoch_burn_and_automatic_phase2_crossover() {
        // Pre-Genesis timestamps are strictly locked in standby countdown (zero early pre-mine!):
        assert_eq!(
            VerifiableGenesisBeacon::evaluate_genesis_standby(
                MAINNET_GENESIS_UNIX - 3_600,
                Some("00000000000000000002a7c4"),
                Some("Early attempt"),
            ),
            GenesisStandbyStatus::StandbyCountdown {
                target_unix: MAINNET_GENESIS_UNIX,
                seconds_remaining: 3_600,
            }
        );
        assert_eq!(NetworkProfile::Mainnet.chain_id(), "xcr-mainnet-2027");

        let GenesisStandbyStatus::ReadyToLaunch(beacon) =
            VerifiableGenesisBeacon::evaluate_genesis_standby(
                MAINNET_GENESIS_UNIX,
                Some("00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"),
                Some("2027-01-01 00:00 UTC — Global Open Monetary Genesis"),
            )
        else {
            panic!("Genesis timestamp with valid public beacon must unlock Epoch 0");
        };
        let mut lifecycle = EpochLifecycleEngine::from_fair_genesis(beacon, 1_000_000);
        assert_eq!(lifecycle.circulating_supply, Amount::ZERO);

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3; 32]);
        let dir = vec![
            (v1.address(), v1.public_key(), 150u16),
            (v2.address(), v2.public_key(), 165u16),
            (v3.address(), v3.public_key(), 180u16),
        ];

        // Epoch 0: Early Phase-1 bootstrap (`50` nodes < `10,000` threshold)
        let vm_cfg = PoncVmConfig::devnet_profile();
        let mut dag0 = EpochShareDag::new(EpochId(0), lifecycle.current_epoch_seed, 3, vm_cfg);
        for (i, addr) in [v1.address(), v2.address(), v3.address()]
            .into_iter()
            .enumerate()
        {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(0),
                &lifecycle.current_epoch_seed,
                addr,
                None,
                dag0.tip_ids(2),
                (i as u64) * 50,
                3,
                &vm_cfg,
            );
            dag0.submit_share(sh).unwrap();
        }
        let early_metrics = MaturityMetrics {
            active_compute_nodes: 50,
            distinct_autonomous_systems: 12,
            consecutive_deep_epochs: 1,
        };
        let r0 = lifecycle.advance_epoch(
            &dag0,
            Amount::from_bits(10_000), // 3,000 bits burned!
            5_000,
            &dir,
            &early_metrics,
            &[],
            None,
        );
        assert!(!r0.phase2_just_unlocked);
        assert_eq!(r0.total_burned, Amount::from_bits(1_500));
        assert_eq!(lifecycle.endurance_pool.balance, Amount::from_bits(1_500));
        assert_eq!(
            r0.circulating_supply,
            Amount::from_bits(100_000_000 - 1_500)
        );
        assert!(matches!(
            r0.active_phase,
            MonetaryPhase::Phase1Bootstrap { .. }
        ));

        // Epoch 1: Network crosses global decentralization maturity -> Phase 2 unlocks automatically!
        let mut dag1 = EpochShareDag::new(EpochId(1), lifecycle.current_epoch_seed, 3, vm_cfg);
        for (i, addr) in [v1.address(), v2.address(), v3.address()]
            .into_iter()
            .enumerate()
        {
            let sh = ComputeShare::mine_cpu_share(
                EpochId(1),
                &lifecycle.current_epoch_seed,
                addr,
                None,
                dag1.tip_ids(2),
                (i as u64) * 50,
                3,
                &vm_cfg,
            );
            dag1.submit_share(sh).unwrap();
        }
        let mature_metrics = MaturityMetrics {
            active_compute_nodes: 12_500,
            distinct_autonomous_systems: 640,
            consecutive_deep_epochs: 45_000,
        };
        let obs = vec![
            BasketObservation {
                validator: v1.address(),
                weight: 800,
                shelter_materials_micros: 1_001_000,
                food_staples_micros: 1_001_000,
                energy_kwh_micros: 1_001_000,
                healthcare_micros: 1_001_000,
                education_micros: 1_001_000,
                compute_bandwidth_micros: 1_001_000,
                scientific_research_micros: 1_001_000,
                emergency_resilience_micros: 1_001_000,
                entertainment_micros: 1_001_000,
            },
            BasketObservation {
                validator: v2.address(),
                weight: 800,
                shelter_materials_micros: 1_001_000,
                food_staples_micros: 1_001_000,
                energy_kwh_micros: 1_001_000,
                healthcare_micros: 1_001_000,
                education_micros: 1_001_000,
                compute_bandwidth_micros: 1_001_000,
                scientific_research_micros: 1_001_000,
                emergency_resilience_micros: 1_001_000,
                entertainment_micros: 1_001_000,
            },
            BasketObservation {
                validator: v3.address(),
                weight: 800,
                shelter_materials_micros: 1_001_000,
                food_staples_micros: 1_001_000,
                energy_kwh_micros: 1_001_000,
                healthcare_micros: 1_001_000,
                education_micros: 1_001_000,
                compute_bandwidth_micros: 1_001_000,
                scientific_research_micros: 1_001_000,
                emergency_resilience_micros: 1_001_000,
                entertainment_micros: 1_001_000,
            },
        ];
        let r1 = lifecycle.advance_epoch(
            &dag1,
            Amount::from_bits(20_000),
            6_200, // Slightly elevated utilization -> dynamic base fee nudges gently
            &dir,
            &mature_metrics,
            &obs,
            Some(995_000),
        );
        assert!(r1.phase2_just_unlocked);
        assert!(matches!(
            r1.active_phase,
            MonetaryPhase::Phase2GlobalBasket {
                basket_index_micros: 1_001_000,
                min_collateral_ratio_bps: 20_000,
                ..
            }
        ));
    }

    #[test]
    fn bitcoin_genesis_proof_verifies_pow_linkage_and_derives_memo_independent_seed() {
        assert_eq!(SEED_NODE_REGIONS.len(), TESTNET_SEED_NODES.len());
        assert_eq!(SEED_NODE_REGIONS.len(), MAINNET_SEED_NODES.len());
        assert_eq!(MAINNET_SEED_NODES.len(), 8);

        let proof = BitcoinGenesisProof::mine_for_test(MAINNET_GENESIS_UNIX, 6, 0x42);
        let child_hash = proof.verify_at(MAINNET_GENESIS_UNIX, 6).unwrap();

        // Tampered prev_block_hash or premature child timestamp must be rejected:
        let mut broken_link = proof;
        broken_link.child_header[10] ^= 0x01;
        assert!(broken_link.verify_at(MAINNET_GENESIS_UNIX, 6).is_err());

        let mut early_child =
            BitcoinGenesisProof::mine_for_test(MAINNET_GENESIS_UNIX - 100, 4, 0x11);
        early_child.parent_header[68..72]
            .copy_from_slice(&((MAINNET_GENESIS_UNIX - 200) as u32).to_le_bytes());
        assert!(early_child.verify_at(MAINNET_GENESIS_UNIX, 4).is_err());

        // Insufficient PoW floor rejected:
        assert!(proof.verify_at(MAINNET_GENESIS_UNIX, 68).is_err());

        // Two peers with completely different human headlines derive the exact same Epoch 0 seed:
        let b1 = VerifiableGenesisBeacon::from_verified_bitcoin_proof(
            MAINNET_GENESIS_UNIX + 20,
            &proof,
            6,
        )
        .unwrap();
        let b2 = VerifiableGenesisBeacon {
            external_randomness_hex: child_hash.to_hex().to_ascii_uppercase(),
            public_headline: "A totally different peer memo string".to_owned(),
            launch_timestamp_unix: MAINNET_GENESIS_UNIX,
        };
        assert_eq!(b1.derive_epoch0_seed(), b2.derive_epoch0_seed());
    }

    #[test]
    fn bitcoin_genesis_chain_proof_verifies_multi_block_depth_and_rejects_broken_links() {
        let chain = BitcoinGenesisChainProof::mine_chain_for_test(MAINNET_GENESIS_UNIX, 5, 6, 0x42);
        assert_eq!(chain.len(), 5);
        assert!(!chain.is_empty());

        let tip_hash = chain.verify_chain(6).unwrap();
        let anchor_hash = chain.verify_chain_at(MAINNET_GENESIS_UNIX, 6).unwrap();
        assert_ne!(tip_hash, anchor_hash);

        // Matches the 2-header proof's genesis boundary block hash (`headers[1]`):
        let two = BitcoinGenesisProof::mine_for_test(MAINNET_GENESIS_UNIX, 6, 0x42);
        assert_eq!(anchor_hash, two.verify_at(MAINNET_GENESIS_UNIX, 6).unwrap());

        // Wire round-trip:
        let raw = chain.to_bytes();
        assert_eq!(raw.len(), 5 * 80);
        assert_eq!(
            BitcoinGenesisChainProof::from_bytes(&raw).as_ref(),
            Some(&chain)
        );
        assert!(BitcoinGenesisChainProof::from_bytes(&raw[..80]).is_none());

        // < 2 headers rejected:
        let single = BitcoinGenesisChainProof {
            headers: vec![chain.headers[0]],
        };
        assert!(single.verify_chain(6).is_err());

        // Broken link in confirmation block #3 rejected:
        let mut broken = chain.clone();
        broken.headers[3][12] ^= 0x80;
        assert!(broken.verify_chain(6).is_err());

        // Insufficient PoW floor rejected:
        assert!(chain.verify_chain(68).is_err());
    }
}
