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

//! Core deterministic types, fixed-point `XCR` arithmetic, `Pocket & Vault` state
//! machines, 4-dot `CredchipStatus`, and phased monetary primitives for Credits (`XCR`).
//!
//! Layer 1 deliberately omits any `freeze` or `blacklist` fields on accounts so bearer
//! sovereignty is enforced structurally at the type level.

#![forbid(unsafe_code)]

use core::fmt;

include!(concat!(env!("OUT_DIR"), "/version_meta.rs"));

/// Release series version (`MAJOR.MINOR`, e.g. `"0.4"`).
pub const SEMVER_VERSION: &str = env!("XCR_SEMVER_VERSION");

/// Short 7-character lowercase Git commit SHA embedded at compile time (e.g. `"fe2b71f"`).
pub const GIT_SHORT_SHA: &str = env!("XCR_COMPUTED_GIT_SHA");

/// Canonical dot-separated artifact version (`MAJOR.MINOR.BUILD.SHA`, e.g. `"0.4.113.fe2b71f"`).
pub const FULL_VERSION: &str = env!("XCR_FULL_VERSION");

/// Official supranational-style ticker for Credits (`ISO 4217` `X`-prefix convention).
pub const TICKER: &str = "XCR";

/// Plain-text Unicode symbol fallback (`∀` — "For All", matching the Double-Bar V geometry).
pub const SYMBOL_FALLBACK: char = '∀';

/// Base integer precision: `1 Credit (XCR) = 1,000,000 bits` (6 decimal places).
pub const BITS_PER_CREDIT: u64 = 1_000_000;

/// Everyday sub-unit: `1 Chip (Centicredit) = 0.01 XCR = 10,000 bits`.
pub const BITS_PER_CHIP: u64 = 10_000;

/// Minimum protocol transfer fee (`10 bits = 0.000010 XCR`).
pub const MIN_BASE_FEE_BITS: u64 = 10;

/// How a node's refusal starts when a payment is turned away by the recipient's own deposit
/// filter, so wallets can recognise it and tell the sender plainly. Reply text only; nothing
/// on-chain depends on it.
pub const DEPOSIT_FILTER_REFUSAL: &str = "refused by the recipient's deposit filter";
/// The node's refusal when the amount is below the recipient's minimum deposit.
pub const DEPOSIT_FILTER_BELOW_MINIMUM: &str =
    "refused by the recipient's deposit filter: the amount is below their minimum deposit";
/// The node's refusal when the recipient only accepts senders they've approved.
pub const DEPOSIT_FILTER_NOT_APPROVED: &str = "refused by the recipient's deposit filter: they only accept payments from senders they've approved";

/// Worker share of transaction fees (`70%` paid immediately to active epoch workers).
pub const FEE_WORKER_SHARE_BPS: u64 = 7_000;

/// Closed-loop Security Endurance Pool share (`15%` recycled smoothly over a 1-year half-life).
pub const FEE_ENDURANCE_SHARE_BPS: u64 = 1_500;

/// Exponential per-epoch drip divisor for `SecurityEndurancePool` (`525,600` 1-min epochs = 1 year).
pub const ENDURANCE_EPOCH_DRIP_DIVISOR: u64 = 525_600;

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

const HEX_DECODE_LUT: [u8; 256] = {
    let mut lut = [0xffu8; 256];
    let mut i = 0u8;
    while i < 10 {
        lut[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut i = 0u8;
    while i < 6 {
        lut[(b'a' + i) as usize] = 10 + i;
        lut[(b'A' + i) as usize] = 10 + i;
        i += 1;
    }
    lut
};

/// Appends lowercase hexadecimal representation of `bytes` directly into `out` without formatting overhead.
#[inline]
pub fn hex_encode_into(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

/// Encodes `bytes` as a lowercase hexadecimal `String`.
#[inline]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    hex_encode_into(&mut out, bytes);
    out
}

/// Decodes a fixed-length hexadecimal string (`2 * N` ASCII hex chars) into `[u8; N]`.
pub fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let b = hex.as_bytes();
    if b.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    let mut bad = 0u8;
    for i in 0..N {
        let hi = HEX_DECODE_LUT[b[2 * i] as usize];
        let lo = HEX_DECODE_LUT[b[2 * i + 1] as usize];
        bad |= hi | lo;
        out[i] = (hi << 4) | lo;
    }
    if (bad & 0xf0) != 0 {
        return None;
    }
    Some(out)
}

/// Decodes an even-length hexadecimal string into a `Vec<u8>`.
pub fn decode_hex_vec(hex: &str) -> Option<Vec<u8>> {
    let b = hex.as_bytes();
    if (b.len() & 1) != 0 {
        return None;
    }
    let mut out = vec![0u8; b.len() / 2];
    for (dst, pair) in out.iter_mut().zip(b.as_chunks::<2>().0.iter()) {
        let hi = HEX_DECODE_LUT[pair[0] as usize];
        let lo = HEX_DECODE_LUT[pair[1] as usize];
        if ((hi | lo) & 0xf0) != 0 {
            return None;
        }
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// Fixed-point non-negative amount denominated in base `bits` (`10^-6 XCR`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(u64);

impl Amount {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn from_chips(chips: u64) -> Option<Self> {
        match chips.checked_mul(BITS_PER_CHIP) {
            Some(bits) => Some(Self(bits)),
            None => None,
        }
    }

    #[inline]
    pub const fn from_credits(credits: u64) -> Option<Self> {
        match credits.checked_mul(BITS_PER_CREDIT) {
            Some(bits) => Some(Self(bits)),
            None => None,
        }
    }

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    /// The amount split for display: (`"1,284"`, `".52"`). The fraction keeps every
    /// significant digit, so money is never rounded away, but always at least two. This is
    /// the one place wallet apps get their number format from.
    pub fn display_parts(self) -> (String, String) {
        let whole = self.0 / BITS_PER_CREDIT;
        let frac = format!("{:06}", self.0 % BITS_PER_CREDIT);
        let trimmed = frac.trim_end_matches('0');
        let frac = if trimmed.len() < 2 {
            &frac[..2]
        } else {
            trimmed
        };
        (group_thousands(whole), format!(".{frac}"))
    }

    /// The exact amount as a plain decimal (`12.340000`), the form amount inputs and
    /// `parse_decimal_xcr` accept. For machines and input boxes, not for display.
    pub fn to_decimal_string(self) -> String {
        format!(
            "{}.{:06}",
            self.0 / BITS_PER_CREDIT,
            self.0 % BITS_PER_CREDIT
        )
    }

    /// Human-friendly form for wallet screens: `1,284.52 XCR` (never `1284.520000 XCR`).
    pub fn format_display(self) -> String {
        let (w, f) = self.display_parts();
        format!("{w}{f} {TICKER}")
    }

    /// Formats with the plain-text Double-Bar V fallback symbol (`∀ 12.340000 XCR`).
    pub fn format_symbolic(self) -> String {
        let whole = self.0 / BITS_PER_CREDIT;
        let frac = self.0 % BITS_PER_CREDIT;
        format!("{SYMBOL_FALLBACK} {whole}.{frac:06} {TICKER}")
    }
}

/// Groups thousands for display: `1284` → `1,284`.
pub fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / BITS_PER_CREDIT;
        let frac = self.0 % BITS_PER_CREDIT;
        write!(f, "{whole}.{frac:06} {TICKER}")
    }
}

/// 256-bit cryptographic digest used across commitments, DAG vertices, and Merkle roots.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub const ZERO: Self = Self([0u8; 32]);

    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Counts leading zero bits in big-endian byte order for PoNC share difficulty checks.
    pub fn leading_zeros(&self) -> u32 {
        let mut count = 0u32;
        for &byte in &self.0 {
            if byte == 0 {
                count += 8;
            } else {
                count += byte.leading_zeros();
                break;
            }
        }
        count
    }

    #[inline]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut prefix = String::with_capacity(16);
        hex_encode_into(&mut prefix, &self.0[..8]);
        write!(f, "Hash32({prefix})")
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Unfreezable 256-bit Layer-1 account or one-time stealth destination address.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub [u8; 32]);

impl Address {
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn short_hex(&self) -> String {
        let mut out = String::with_capacity(17);
        out.push_str("xcr1_");
        hex_encode_into(&mut out, &self.0[..6]);
        out
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.short_hex())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.short_hex())
    }
}

/// Monotonically increasing PoNC / quorum epoch index (`Genesis = EpochId(0)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochId(pub u64);

/// Closed-loop `70% Worker / 15% Endurance Pool / 15% Burn` anti-gaming fee decomposition.
///
/// Any validator attempting to self-spam loses `30%` (`15%` Endurance lock + `15%` permanent burn)
/// immediately in the current epoch, while busy commercial eras pre-fund future years of node
/// security via `endurance_deposit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSplit {
    pub total: Amount,
    pub worker_reward: Amount,
    pub endurance_deposit: Amount,
    pub burned: Amount,
}

impl FeeSplit {
    /// Splits `fee` into `70%` immediate worker payout, `15%` `SecurityEndurancePool` deposit,
    /// and `15%` permanent supply burn.
    /// Bit conservation (`worker_reward + endurance_deposit + burned == total`) holds unconditionally.
    pub const fn compute(fee: Amount) -> Self {
        let bits = fee.bits();
        let worker_bits = ((bits as u128 * FEE_WORKER_SHARE_BPS as u128) / 10_000) as u64;
        let endurance_bits = ((bits as u128 * FEE_ENDURANCE_SHARE_BPS as u128) / 10_000) as u64;
        let burned_bits = bits - worker_bits - endurance_bits;
        Self {
            total: fee,
            worker_reward: Amount::from_bits(worker_bits),
            endurance_deposit: Amount::from_bits(endurance_bits),
            burned: Amount::from_bits(burned_bits),
        }
    }

    /// Supply-preserving fee split (`docs/LONG_TERM_SUSTAINABILITY.md` #16): keeps the `30%`
    /// anti-self-spam validator haircut intact (`worker_reward == 70%`), while routing the `15%`
    /// burn portion into `SecurityEndurancePool` whenever `circulating_supply < supply_floor` so
    /// high global velocity + natural century key loss can never contract supply toward zero.
    pub const fn compute_with_supply_guard(
        fee: Amount,
        circulating_supply: Amount,
        supply_floor: Amount,
    ) -> Self {
        let base = Self::compute(fee);
        if circulating_supply.bits() < supply_floor.bits() {
            Self {
                total: fee,
                worker_reward: base.worker_reward,
                endurance_deposit: Amount::from_bits(
                    base.endurance_deposit.bits() + base.burned.bits(),
                ),
                burned: Amount::ZERO,
            }
        } else {
            base
        }
    }
}

/// On-chain **Security Endurance Pool** recycling `15%` of transaction fees across future epochs
/// along a smooth ~1-year exponential decay curve so security never starves during quiet eras.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecurityEndurancePool {
    pub balance: Amount,
}

impl SecurityEndurancePool {
    pub const fn new() -> Self {
        Self {
            balance: Amount::ZERO,
        }
    }

    pub fn deposit(&mut self, incoming: Amount) {
        self.balance = self.balance.saturating_add(incoming);
    }

    /// Releases `1 / 525,600` (at least `1 bit` when non-empty) of the Endurance Pool to workers.
    pub fn drip_for_epoch(&mut self) -> Amount {
        if self.balance.is_zero() {
            return Amount::ZERO;
        }
        let drip_bits = (self.balance.bits() / ENDURANCE_EPOCH_DRIP_DIVISOR).max(1);
        let drip = Amount::from_bits(drip_bits);
        self.balance = self.balance.checked_sub(drip).unwrap_or(Amount::ZERO);
        drip
    }
}

/// Dynamic base-fee controller targeting ~50% capacity utilization while pinning micro-fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicFeeController {
    base_fee_bits: u64,
    min_fee_bits: u64,
    target_utilization_bps: u32,
}

impl DynamicFeeController {
    pub const fn new_default() -> Self {
        Self {
            base_fee_bits: 100, // 0.000100 XCR
            min_fee_bits: MIN_BASE_FEE_BITS,
            target_utilization_bps: 5_000,
        }
    }

    #[inline]
    pub const fn new_elastic_1bit_floor() -> Self {
        Self {
            base_fee_bits: 100,
            min_fee_bits: 1,
            target_utilization_bps: 5_000,
        }
    }

    #[inline]
    pub const fn base_fee(&self) -> Amount {
        Amount::from_bits(self.base_fee_bits)
    }

    /// Smoothly dampens or raises `base_fee_bits` by at most +/-12.5% per settlement window.
    pub fn on_window_utilization(&mut self, utilization_bps: u32) {
        let capped = utilization_bps.min(10_000);
        let denom = (self.target_utilization_bps as u128).saturating_mul(8);
        if capped > self.target_utilization_bps {
            let excess = (capped - self.target_utilization_bps) as u128;
            let delta = (self.base_fee_bits as u128 * excess)
                .checked_div(denom)
                .unwrap_or(0);
            let next = (self.base_fee_bits as u128).saturating_add(delta.max(1));
            self.base_fee_bits = next.min(u64::MAX as u128) as u64;
        } else if capped < self.target_utilization_bps {
            let slack = (self.target_utilization_bps - capped) as u128;
            let mut delta = (self.base_fee_bits as u128 * slack)
                .checked_div(denom)
                .unwrap_or(0)
                .min(u64::MAX as u128) as u64;
            // Century fee elasticity (`docs/LONG_TERM_SUSTAINABILITY.md` #5): when utilization is
            // under 25% (`< 2_500 bps`) and integer truncation stalls small `base_fee_bits` above
            // `min_fee_bits`, step down by 1 bit per window so quiet eras reach the `1-bit` floor.
            if capped < 2_500 && delta == 0 && self.base_fee_bits > self.min_fee_bits {
                delta = 1;
            }
            self.base_fee_bits = self
                .base_fee_bits
                .saturating_sub(delta)
                .max(self.min_fee_bits);
        }
    }
}

/// Versioned cryptographic state-commitment envelope (`docs/LONG_TERM_SUSTAINABILITY.md` #14),
/// allowing future protocol eras to widen state roots from 256-bit (`SHA-256` / `RPO-256`) to
/// 384-bit (`SHA-3-384`) or 512-bit (`SHA-3-512`) without rewriting wire structs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateCommitment {
    /// Genesis v1 256-bit state root (`tag = 1`, `32` bytes).
    V1_256(Hash32),
    /// Post-century 384-bit state root (`tag = 2`, `48` bytes).
    V2_384([u8; 48]),
    /// Maximum-margin 512-bit state root (`tag = 3`, `64` bytes).
    V3_512([u8; 64]),
}

impl StateCommitment {
    pub const TAG_V1_256: u8 = 1;
    pub const TAG_V2_384: u8 = 2;
    pub const TAG_V3_512: u8 = 3;

    #[inline]
    pub const fn bit_width(&self) -> u16 {
        match self {
            Self::V1_256(_) => 256,
            Self::V2_384(_) => 384,
            Self::V3_512(_) => 512,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::V1_256(h) => {
                let mut out = Vec::with_capacity(33);
                out.push(Self::TAG_V1_256);
                out.extend_from_slice(h.as_bytes());
                out
            }
            Self::V2_384(b) => {
                let mut out = Vec::with_capacity(49);
                out.push(Self::TAG_V2_384);
                out.extend_from_slice(b);
                out
            }
            Self::V3_512(b) => {
                let mut out = Vec::with_capacity(65);
                out.push(Self::TAG_V3_512);
                out.extend_from_slice(b);
                out
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&tag, rest) = bytes.split_first()?;
        match tag {
            Self::TAG_V1_256 if rest.len() == 32 => {
                Some(Self::V1_256(Hash32::from_bytes(rest.try_into().ok()?)))
            }
            Self::TAG_V2_384 if rest.len() == 48 => Some(Self::V2_384(rest.try_into().ok()?)),
            Self::TAG_V3_512 if rest.len() == 64 => Some(Self::V3_512(rest.try_into().ok()?)),
            _ => None,
        }
    }
}

/// 4-Dot Credchip visual status indicator surfaced on hardware cards and mobile wallets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CredchipStatus {
    /// Dot 1: Spending Pocket funded and ready for ~200 ms tap-to-pay.
    pub pocket_active: bool,
    /// Dot 2: Savings Vault withdrawal time-lock and hash-based (WOTS+) guardian root armed.
    pub vault_shielded: bool,
    /// Dot 3: Client-side ZK Proof of Innocence tree synced for regulated commerce.
    pub zk_proof_synced: bool,
    /// Dot 4: Local PoNC CPU / edge relay worker earning epoch micro-rewards.
    pub node_earning: bool,
}

impl CredchipStatus {
    pub const fn active_dots(&self) -> u8 {
        (self.pocket_active as u8)
            + (self.vault_shielded as u8)
            + (self.zk_proof_synced as u8)
            + (self.node_earning as u8)
    }
}

/// Maximum concurrent unmatured withdrawals queued inside a single `VaultState`.
pub const MAX_PENDING_VAULT_WITHDRAWALS: usize = 64;

/// Errors produced by `Pocket` and `Vault` sovereign account transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    InsufficientBalance {
        available: Amount,
        requested: Amount,
    },
    DailyPocketLimitExceeded {
        remaining_today: Amount,
        requested: Amount,
    },
    InvalidNonce {
        expected: u64,
        actual: u64,
    },
    AmountOverflow,
    WithdrawalNotFound(u64),
    ZeroWithdrawalAmount,
    PendingWithdrawalLimitExceeded {
        max_pending: usize,
    },
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientBalance {
                available,
                requested,
            } => {
                write!(
                    f,
                    "insufficient balance: available {available}, requested {requested}"
                )
            }
            Self::DailyPocketLimitExceeded {
                remaining_today,
                requested,
            } => {
                write!(
                    f,
                    "daily Pocket tap limit exceeded: remaining {remaining_today}, requested {requested}"
                )
            }
            Self::InvalidNonce { expected, actual } => {
                write!(
                    f,
                    "invalid account nonce: expected {expected}, got {actual}"
                )
            }
            Self::AmountOverflow => f.write_str("fixed-point XCR amount overflow"),
            Self::WithdrawalNotFound(id) => write!(f, "pending Vault withdrawal #{id} not found"),
            Self::ZeroWithdrawalAmount => {
                f.write_str("Vault withdrawal amount must be greater than zero")
            }
            Self::PendingWithdrawalLimitExceeded { max_pending } => {
                write!(
                    f,
                    "maximum pending Vault withdrawals ({max_pending}) reached"
                )
            }
        }
    }
}

impl std::error::Error for AccountError {}

/// Instant-tap `Spending Pocket`, signed with an edwards25519 Schnorr key
/// (`SignatureScheme::PocketSchnorr25519`) and bounded by a daily limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PocketState {
    pub balance: Amount,
    pub nonce: u64,
    pub daily_spent: Amount,
    pub daily_limit: Amount,
    pub current_day: u64,
    /// A spare 32-byte commitment, [`Hash32::ZERO`] while unset. No operation sets it yet. It
    /// is kept for an upgrade that lets an account commit to a second key (a quantum-safe
    /// escape key, or the record of a key rotation) without changing how a Pocket is stored
    /// or hashed into the state root: a Pocket whose slot is unset has the leaf it has today,
    /// so one proof of a Pocket also proves whether its slot is set.
    pub aux_commitment: Hash32,
}

impl PocketState {
    pub const fn new(balance: Amount, daily_limit: Amount) -> Self {
        Self {
            balance,
            nonce: 0,
            daily_spent: Amount::ZERO,
            daily_limit,
            current_day: 0,
            aux_commitment: Hash32::ZERO,
        }
    }

    /// Executes a 1-RTT single-owner debit, enforcing nonce sequence and daily tap cap.
    pub fn spend_fast(
        &mut self,
        total_debit: Amount,
        nonce: u64,
        day_index: u64,
    ) -> Result<(), AccountError> {
        if nonce != self.nonce {
            return Err(AccountError::InvalidNonce {
                expected: self.nonce,
                actual: nonce,
            });
        }
        if day_index > self.current_day {
            self.current_day = day_index;
            self.daily_spent = Amount::ZERO;
        }
        let remaining_today = self
            .daily_limit
            .checked_sub(self.daily_spent)
            .unwrap_or(Amount::ZERO);
        if total_debit > remaining_today {
            return Err(AccountError::DailyPocketLimitExceeded {
                remaining_today,
                requested: total_debit,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        let next_daily = self
            .daily_spent
            .checked_add(total_debit)
            .ok_or(AccountError::AmountOverflow)?;

        self.balance = next_balance;
        self.daily_spent = next_daily;
        self.nonce += 1;
        Ok(())
    }

    /// Executes a contract or shielded-pool debit from a `Pocket` without incrementing the
    /// fast-path sequence `nonce` (contracts carry their own signed domain IDs), while strictly
    /// enforcing `daily_limit` and advancing `current_day`.
    pub fn debit_contract(
        &mut self,
        total_debit: Amount,
        day_index: u64,
    ) -> Result<(), AccountError> {
        if day_index > self.current_day {
            self.current_day = day_index;
            self.daily_spent = Amount::ZERO;
        }
        let remaining_today = self
            .daily_limit
            .checked_sub(self.daily_spent)
            .unwrap_or(Amount::ZERO);
        if total_debit > remaining_today {
            return Err(AccountError::DailyPocketLimitExceeded {
                remaining_today,
                requested: total_debit,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        let next_daily = self
            .daily_spent
            .checked_add(total_debit)
            .ok_or(AccountError::AmountOverflow)?;
        self.balance = next_balance;
        self.daily_spent = next_daily;
        Ok(())
    }

    pub fn credit(&mut self, incoming: Amount) -> Result<(), AccountError> {
        self.balance = self
            .balance
            .checked_add(incoming)
            .ok_or(AccountError::AmountOverflow)?;
        Ok(())
    }

    /// Sweeps `amount` (paying `fee`) from this `Pocket` into the **same owner's** time-locked
    /// `Savings Vault` (`docs/LONG_TERM_SUSTAINABILITY.md` #25), bypassing `daily_limit` so a
    /// dormant pocket whose historical `daily_limit` fell below a future century's `base_fee` can
    /// always rescue its own funds into Vault custody.
    pub fn rescue_to_own_vault(
        &mut self,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    ) -> Result<(), AccountError> {
        if nonce != self.nonce {
            return Err(AccountError::InvalidNonce {
                expected: self.nonce,
                actual: nonce,
            });
        }
        if amount.is_zero() {
            return Err(AccountError::ZeroWithdrawalAmount);
        }
        let total_debit = amount
            .checked_add(fee)
            .ok_or(AccountError::AmountOverflow)?;
        let next_balance =
            self.balance
                .checked_sub(total_debit)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: total_debit,
                })?;
        self.balance = next_balance;
        self.nonce += 1;
        Ok(())
    }
}

/// Time-locked withdrawal queued inside a user's `Savings Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWithdrawal {
    pub id: u64,
    pub destination: Address,
    pub amount: Amount,
    pub unlock_at_ms: u64,
}

/// Wrench-attack-resistant `Savings Vault` with protocol-enforced cooling window
/// and hash-based WOTS+ guardian Merkle root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultState {
    pub balance: Amount,
    pub timelock_ms: u64,
    pub guardian_threshold: u8,
    pub pq_guardian_root: Hash32,
    pub next_withdrawal_id: u64,
    pub pending: Vec<PendingWithdrawal>,
}

impl VaultState {
    pub const fn new(
        balance: Amount,
        timelock_ms: u64,
        guardian_threshold: u8,
        pq_guardian_root: Hash32,
    ) -> Self {
        Self {
            balance,
            timelock_ms,
            guardian_threshold,
            pq_guardian_root,
            next_withdrawal_id: 1,
            pending: Vec::new(),
        }
    }

    /// Escrows `amount` into a time-locked withdrawal maturing at `now_ms + timelock_ms`.
    pub fn queue_withdrawal(
        &mut self,
        destination: Address,
        amount: Amount,
        now_ms: u64,
    ) -> Result<u64, AccountError> {
        if amount.is_zero() {
            return Err(AccountError::ZeroWithdrawalAmount);
        }
        if self.pending.len() >= MAX_PENDING_VAULT_WITHDRAWALS {
            return Err(AccountError::PendingWithdrawalLimitExceeded {
                max_pending: MAX_PENDING_VAULT_WITHDRAWALS,
            });
        }
        let next_balance =
            self.balance
                .checked_sub(amount)
                .ok_or(AccountError::InsufficientBalance {
                    available: self.balance,
                    requested: amount,
                })?;
        let unlock_at_ms = now_ms
            .checked_add(self.timelock_ms)
            .ok_or(AccountError::AmountOverflow)?;
        let id = self.next_withdrawal_id;
        self.next_withdrawal_id = self
            .next_withdrawal_id
            .checked_add(1)
            .ok_or(AccountError::AmountOverflow)?;
        self.balance = next_balance;
        self.pending.push(PendingWithdrawal {
            id,
            destination,
            amount,
            unlock_at_ms,
        });
        Ok(id)
    }

    /// Cancels an unmatured withdrawal under duress/phishing recovery, restoring `Vault` funds.
    pub fn emergency_cancel(&mut self, withdrawal_id: u64) -> Result<Amount, AccountError> {
        let pos = self
            .pending
            .iter()
            .position(|w| w.id == withdrawal_id)
            .ok_or(AccountError::WithdrawalNotFound(withdrawal_id))?;
        let cancelled = self.pending.remove(pos);
        self.balance = self
            .balance
            .checked_add(cancelled.amount)
            .ok_or(AccountError::AmountOverflow)?;
        Ok(cancelled.amount)
    }

    /// Releases all queued withdrawals whose cooling window has elapsed (`unlock_at_ms <= now_ms`).
    pub fn release_matured(&mut self, now_ms: u64) -> Vec<PendingWithdrawal> {
        let mut matured = Vec::new();
        let mut remaining = Vec::with_capacity(self.pending.len());
        for item in self.pending.drain(..) {
            if item.unlock_at_ms <= now_ms {
                matured.push(item);
            } else {
                remaining.push(item);
            }
        }
        self.pending = remaining;
        matured
    }
}

/// Objective on-chain decentralization metrics gating Phase 1 -> Phase 2 activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaturityMetrics {
    pub active_compute_nodes: u32,
    pub distinct_autonomous_systems: u32,
    pub consecutive_deep_epochs: u32,
}

impl MaturityMetrics {
    pub const MIN_NODES_FOR_PHASE2: u32 = 10_000;
    pub const MIN_ASNS_FOR_PHASE2: u32 = 500;
    pub const MIN_DEEP_EPOCHS: u32 = 43_200; // ~30 days of 1-minute epochs

    pub const fn can_activate_phase2(&self) -> bool {
        self.active_compute_nodes >= Self::MIN_NODES_FOR_PHASE2
            && self.distinct_autonomous_systems >= Self::MIN_ASNS_FOR_PHASE2
            && self.consecutive_deep_epochs >= Self::MIN_DEEP_EPOCHS
    }
}

/// Option C Phased Monetary Policy state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonetaryPhase {
    /// Phase 1: Zero-oracle scarce sound money earned 100% via PoNC from Genesis (`0 XCR` premine).
    Phase1Bootstrap {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
    },
    /// Phase 2: Unlocks >=200% over-collateralized Reserve Vaults tracking a Global CPI Basket.
    Phase2GlobalBasket {
        epoch: EpochId,
        basket_index_micros: u64,
        min_collateral_ratio_bps: u32,
    },
}

/// Layer-1 transaction payload variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionKind {
    /// Single-owner 1-RTT Fast-Path payment (~150-250 ms deterministic settlement).
    FastTransfer {
        from: Address,
        to_stealth: Address,
        stealth_view_tag: u8,
        amount: Amount,
        fee: Amount,
        nonce: u64,
        commitment: Hash32,
        innocence_nullifier: Option<Hash32>,
    },
    /// Shared/stateful Vault time-locked withdrawal initiation (routes via 3-round BFT DAG).
    VaultQueueWithdrawal {
        vault_owner: Address,
        destination: Address,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    },
    /// Emergency cancellation of a pending Vault withdrawal (routes via 3-round BFT DAG).
    VaultEmergencyCancel {
        vault_owner: Address,
        withdrawal_id: u64,
        fee: Amount,
        nonce: u64,
    },
}

/// Signed Layer-1 Credits transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub id: Hash32,
    pub kind: TransactionKind,
    pub signature_bytes: Vec<u8>,
}

impl Transaction {
    /// Returns `true` if this transaction touches only single-owner `Pocket` state
    /// and therefore qualifies for 1-RTT Fast-Path finality (~150-250 ms, zero MEV).
    pub const fn is_single_owner_fast_path(&self) -> bool {
        matches!(self.kind, TransactionKind::FastTransfer { .. })
    }

    pub const fn fee(&self) -> Amount {
        match &self.kind {
            TransactionKind::FastTransfer { fee, .. }
            | TransactionKind::VaultQueueWithdrawal { fee, .. }
            | TransactionKind::VaultEmergencyCancel { fee, .. } => *fee,
        }
    }
}

// =============================================================================================
// Protocol-Native Multi-Recipient Heartbeat Legacy Splits
// =============================================================================================

/// Maximum recipients (`people, charities, foundations, organisations`) in one `LegacySplitPolicy`.
pub const MAX_LEGACY_RECIPIENTS: usize = 32;

/// Exact basis-point sum (`10,000 bps == 100.00%`) required across all legacy recipients.
pub const LEGACY_BPS_TOTAL: u16 = 10_000;

/// Fixed plaintext capacity (`512` UTF-8 zero-padded bytes) of a per-recipient legacy personal note.
pub const LEGACY_NOTE_PLAIN_BYTES: usize = 512;

/// Fixed wire size (`12B` nonce + `512B` padded UTF-8 + `16B` ChaCha20-Poly1305 tag = `540` bytes)
/// of every per-recipient quantum-encrypted personal note, hiding whether a note was written.
pub const LEGACY_NOTE_SEALED_BYTES: usize = 540;

/// ML-KEM-768 ciphertext byte length when a legacy allocation uses stealth/post-quantum wrapping.
pub const LEGACY_KEM_CT_BYTES: usize = 1_088;

/// Validation errors for a [`LegacySplitPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyPolicyError {
    EmptyRecipients,
    TooManyRecipients,
    ZeroShareBps,
    ShareBpsSumMismatch { actual_sum: u32 },
    InvalidDeedsRecipientIndex,
    InvalidKemCiphertextLen,
    InactivityWindowOutOfBounds,
    GraceWindowOutOfBounds,
}

impl fmt::Display for LegacyPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRecipients => f.write_str("legacy policy requires at least 1 recipient"),
            Self::TooManyRecipients => write!(
                f,
                "legacy policy allows at most {MAX_LEGACY_RECIPIENTS} recipients"
            ),
            Self::ZeroShareBps => {
                f.write_str("every legacy recipient must receive at least 1 bps (0.01%)")
            }
            Self::ShareBpsSumMismatch { actual_sum } => write!(
                f,
                "legacy recipient percentages must total 100.00% (10,000 bps, got {actual_sum} bps)"
            ),
            Self::InvalidDeedsRecipientIndex => {
                f.write_str("deeds_recipient_index is out of bounds for allocations")
            }
            Self::InvalidKemCiphertextLen => {
                f.write_str("legacy kem_ciphertext must be empty or 1,088 bytes (ML-KEM-768)")
            }
            Self::InactivityWindowOutOfBounds => {
                f.write_str("legacy inactivity_epochs is outside the network's allowed bounds")
            }
            Self::GraceWindowOutOfBounds => {
                f.write_str("legacy grace_epochs is outside the network's allowed bounds")
            }
        }
    }
}

/// One recipient entry in a multi-recipient [`LegacySplitPolicy`].
///
/// When derived from a recipient's stealth address (`xcrstealth2_`) or `@handle.xcr`, `destination`
/// is a fresh one-time stealth address (`kem_ciphertext` = 1,088 bytes) so **nobody on-chain can
/// tell who is in the plan or what percentage they receive while the owner is alive**, and wallets
/// strictly ignore unfinalized policies until distribution completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyAllocation {
    /// One-time stealth destination address (recommended) or direct Pocket / multisig `Address`.
    pub destination: Address,
    /// Exact share in basis points (`1..=10,000`, summing to `10,000` across the policy).
    pub share_bps: u16,
    /// X25519 ephemeral public key (`[0; 32]` when targeting a direct non-stealth Pocket).
    pub ephemeral_pub: [u8; 32],
    /// 1-byte stealth view tag (`0` when targeting a direct non-stealth Pocket).
    pub view_tag: u8,
    /// Optional 1,088-byte ML-KEM-768 ciphertext wrapping both stealth shared secret and note key.
    pub kem_ciphertext: Vec<u8>,
    /// Fixed `540`-byte ChaCha20-Poly1305 ciphertext (`12B` nonce + `512B` padded UTF-8 + `16B` tag).
    pub sealed_note: [u8; LEGACY_NOTE_SEALED_BYTES],
}

/// On-chain Heartbeat Legacy Split configuration attached to an owner's `Pocket` / `Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySplitPolicy {
    pub owner: Address,
    pub allocations: Vec<LegacyAllocation>,
    pub inactivity_epochs: u64,
    pub grace_epochs: u64,
    pub deeds_recipient_index: u8,
    /// Optional SHA-256 commitment (`XCR.LEGACY.POOL_OWNER.V1`) to the owner's STARK pool `owner`
    /// digest so `SpendAir` Branch-B estate sweeps route 100% through this exact percentage table.
    pub pool_owner_commitment: Hash32,
}

impl LegacySplitPolicy {
    /// Validates recipient count, `10,000` bps conservation, stealth ciphertext sizes, and epoch windows.
    pub fn validate(
        &self,
        min_inactivity_epochs: u64,
        max_inactivity_epochs: u64,
        min_grace_epochs: u64,
        max_grace_epochs: u64,
    ) -> Result<(), LegacyPolicyError> {
        if self.allocations.is_empty() {
            return Err(LegacyPolicyError::EmptyRecipients);
        }
        if self.allocations.len() > MAX_LEGACY_RECIPIENTS {
            return Err(LegacyPolicyError::TooManyRecipients);
        }
        if (self.deeds_recipient_index as usize) >= self.allocations.len() {
            return Err(LegacyPolicyError::InvalidDeedsRecipientIndex);
        }
        if !(min_inactivity_epochs..=max_inactivity_epochs).contains(&self.inactivity_epochs) {
            return Err(LegacyPolicyError::InactivityWindowOutOfBounds);
        }
        if !(min_grace_epochs..=max_grace_epochs).contains(&self.grace_epochs) {
            return Err(LegacyPolicyError::GraceWindowOutOfBounds);
        }
        let mut sum: u32 = 0;
        for a in &self.allocations {
            if a.share_bps == 0 {
                return Err(LegacyPolicyError::ZeroShareBps);
            }
            if !a.kem_ciphertext.is_empty() && a.kem_ciphertext.len() != LEGACY_KEM_CT_BYTES {
                return Err(LegacyPolicyError::InvalidKemCiphertextLen);
            }
            sum += u32::from(a.share_bps);
        }
        if sum != u32::from(LEGACY_BPS_TOTAL) {
            return Err(LegacyPolicyError::ShareBpsSumMismatch { actual_sum: sum });
        }
        Ok(())
    }

    /// Splits `total` across `self.allocations` with zero dust lost (any `< N`-bit remainder goes
    /// deterministically to `allocations[0]`).
    pub fn split_amount(&self, total: Amount) -> Option<Vec<(Address, Amount)>> {
        let bps: Vec<u16> = self.allocations.iter().map(|a| a.share_bps).collect();
        let shares = split_bits_by_bps(total.bits(), &bps)?;
        Some(
            self.allocations
                .iter()
                .zip(shares)
                .map(|(a, bits)| (a.destination, Amount::from_bits(bits)))
                .collect(),
        )
    }
}

/// Deterministically divides `total_bits` across `bps_list` (`sum == 10,000`) using 128-bit math
/// so no overflow can occur and `out.iter().sum::<u64>() == total_bits` holds unconditionally.
pub fn split_bits_by_bps(total_bits: u64, bps_list: &[u16]) -> Option<Vec<u64>> {
    if bps_list.is_empty() || bps_list.len() > MAX_LEGACY_RECIPIENTS {
        return None;
    }
    let mut bps_sum: u32 = 0;
    for &bps in bps_list {
        if bps == 0 {
            return None;
        }
        bps_sum += u32::from(bps);
    }
    if bps_sum != u32::from(LEGACY_BPS_TOTAL) {
        return None;
    }
    let mut out = Vec::with_capacity(bps_list.len());
    let mut distributed: u64 = 0;
    for &bps in bps_list {
        let part =
            ((u128::from(total_bits) * u128::from(bps)) / u128::from(LEGACY_BPS_TOTAL)) as u64;
        distributed = distributed.checked_add(part)?;
        out.push(part);
    }
    let remainder = total_bits.checked_sub(distributed)?;
    out[0] = out[0].checked_add(remainder)?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_amounts_read_like_money() {
        let a = |bits| Amount::from_bits(bits).format_display();
        assert_eq!(a(1_284_520_000), "1,284.52 XCR");
        assert_eq!(a(5_000_000), "5.00 XCR");
        assert_eq!(a(1_234_567), "1.234567 XCR");
        assert_eq!(a(0), "0.00 XCR");
        assert_eq!(a(1_000_000_000_000), "1,000,000.00 XCR");
        assert_eq!(group_thousands(250_000), "250,000");
        assert_eq!(group_thousands(999), "999");
    }

    #[test]
    fn denominations_and_fee_split_conserve_every_bit() {
        let one_credit = Amount::from_credits(1).unwrap();
        let hundred_chips = Amount::from_chips(100).unwrap();
        assert_eq!(one_credit, hundred_chips);
        assert_eq!(one_credit.bits(), 1_000_000);
        assert_eq!(one_credit.format_symbolic(), "∀ 1.000000 XCR");

        for raw_fee in [10u64, 17, 99, 100, 1_000, 999_999] {
            let split = FeeSplit::compute(Amount::from_bits(raw_fee));
            assert_eq!(
                split
                    .worker_reward
                    .checked_add(split.endurance_deposit)
                    .unwrap()
                    .checked_add(split.burned)
                    .unwrap(),
                split.total
            );
        }

        let mut endurance = SecurityEndurancePool::new();
        endurance.deposit(Amount::from_credits(525_600).unwrap());
        let drip = endurance.drip_for_epoch();
        assert_eq!(drip, Amount::from_credits(1).unwrap());
    }

    #[test]
    fn pocket_limit_and_vault_emergency_cancel() {
        let mut pocket = PocketState::new(
            Amount::from_credits(500).unwrap(),
            Amount::from_credits(100).unwrap(),
        );
        pocket
            .spend_fast(Amount::from_credits(60).unwrap(), 0, 1)
            .unwrap();
        assert_eq!(
            pocket.spend_fast(Amount::from_credits(50).unwrap(), 1, 1),
            Err(AccountError::DailyPocketLimitExceeded {
                remaining_today: Amount::from_credits(40).unwrap(),
                requested: Amount::from_credits(50).unwrap(),
            })
        );

        let mut vault = VaultState::new(
            Amount::from_credits(10_000).unwrap(),
            86_400_000,
            2,
            Hash32::from_bytes([7u8; 32]),
        );
        let dest = Address::from_bytes([9u8; 32]);
        let wid = vault
            .queue_withdrawal(dest, Amount::from_credits(5_000).unwrap(), 1_000)
            .unwrap();
        assert_eq!(vault.balance, Amount::from_credits(5_000).unwrap());
        assert!(vault.release_matured(50_000).is_empty());

        let restored = vault.emergency_cancel(wid).unwrap();
        assert_eq!(restored, Amount::from_credits(5_000).unwrap());
        assert_eq!(vault.balance, Amount::from_credits(10_000).unwrap());
    }

    #[test]
    fn fast_hex_encode_and_decode_roundtrip() {
        let sample: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ 0xa5);
        let hex = hex_encode(&sample);
        assert_eq!(hex, Hash32(sample).to_hex());
        assert_eq!(decode_hex_array::<32>(&hex), Some(sample));
        assert_eq!(decode_hex_array::<32>(&hex.to_uppercase()), Some(sample));
        assert_eq!(decode_hex_vec(&hex).as_deref(), Some(&sample[..]));

        assert_eq!(
            decode_hex_array::<4>("deadbeef"),
            Some([0xde, 0xad, 0xbe, 0xef])
        );
        assert_eq!(decode_hex_array::<4>("deadbee"), None);
        assert_eq!(decode_hex_array::<4>("deadbeeg"), None);
        assert_eq!(decode_hex_vec("abc"), None);
        assert_eq!(decode_hex_vec("zz"), None);
    }

    #[test]
    fn build_number_and_short_git_hash_version_format() {
        assert_eq!(SEMVER_VERSION, "0.5");
        let expected = format!("{SEMVER_VERSION}.{BUILD_NUMBER}.{GIT_SHORT_SHA}");
        assert_eq!(FULL_VERSION, expected);
        const { assert!(BUILD_NUMBER >= 113) };
        assert_eq!(GIT_SHORT_SHA.len(), 7);
        assert!(
            GIT_SHORT_SHA
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    #[test]
    fn legacy_split_policy_conserves_every_bit_across_people_and_charities() {
        let mk_alloc = |b: u8, bps: u16| LegacyAllocation {
            destination: Address::from_bytes([b; 32]),
            share_bps: bps,
            ephemeral_pub: [0; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0u8; LEGACY_NOTE_SEALED_BYTES],
        };
        // 50.00% partner, 20.00% child, 15.00% best friend, 15.00% charity = 10,000 bps:
        let policy = LegacySplitPolicy {
            owner: Address::from_bytes([1; 32]),
            allocations: vec![
                mk_alloc(2, 5_000),
                mk_alloc(3, 2_000),
                mk_alloc(4, 1_500),
                mk_alloc(5, 1_500),
            ],
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::ZERO,
        };
        assert_eq!(policy.validate(43_200, 2_628_000, 43_200, 129_600), Ok(()));

        for raw_bits in [0u64, 1, 3, 7, 9_999, 1_000_000_003, u64::MAX / 2] {
            let splits = policy.split_amount(Amount::from_bits(raw_bits)).unwrap();
            let sum: u64 = splits.iter().map(|(_, a)| a.bits()).sum();
            assert_eq!(sum, raw_bits);
        }

        // Sums != 10,000 bps are rejected:
        let mut bad = policy.clone();
        bad.allocations[3].share_bps = 1_499;
        assert_eq!(
            bad.validate(43_200, 2_628_000, 43_200, 129_600),
            Err(LegacyPolicyError::ShareBpsSumMismatch { actual_sum: 9_999 })
        );
    }

    #[test]
    fn large_fee_split_dynamic_fee_saturation_and_vault_pending_cap() {
        // Above 2.63B XCR (`u64::MAX / 7_000`), u128 FeeSplit preserves exact 70% / 15% / 15% shares:
        let ten_billion_xcr = Amount::from_bits(10_000_000_000 * BITS_PER_CREDIT);
        let split = FeeSplit::compute(ten_billion_xcr);
        assert_eq!(
            split.worker_reward,
            Amount::from_bits(7_000_000_000 * BITS_PER_CREDIT)
        );
        assert_eq!(
            split.endurance_deposit,
            Amount::from_bits(1_500_000_000 * BITS_PER_CREDIT)
        );
        assert_eq!(
            split.burned,
            Amount::from_bits(1_500_000_000 * BITS_PER_CREDIT)
        );

        let max_split = FeeSplit::compute(Amount::from_bits(u64::MAX));
        assert_eq!(
            max_split
                .worker_reward
                .checked_add(max_split.endurance_deposit)
                .unwrap()
                .checked_add(max_split.burned)
                .unwrap(),
            Amount::from_bits(u64::MAX)
        );
        assert_eq!(
            max_split.worker_reward.bits(),
            ((u64::MAX as u128 * 7_000) / 10_000) as u64
        );

        // DynamicFeeController never overflows u64 even near u64::MAX:
        let mut ctrl = DynamicFeeController {
            base_fee_bits: u64::MAX - 10,
            min_fee_bits: MIN_BASE_FEE_BITS,
            target_utilization_bps: 5_000,
        };
        ctrl.on_window_utilization(10_000);
        assert_eq!(ctrl.base_fee().bits(), u64::MAX);
        ctrl.on_window_utilization(0);
        assert!(ctrl.base_fee().bits() < u64::MAX);

        // VaultState rejects 0-bit withdrawals and caps pending queue at MAX_PENDING_VAULT_WITHDRAWALS:
        let mut vault = VaultState::new(
            Amount::from_credits(1_000).unwrap(),
            60_000,
            1,
            Hash32::from_bytes([3u8; 32]),
        );
        let dest = Address::from_bytes([4u8; 32]);
        assert_eq!(
            vault.queue_withdrawal(dest, Amount::ZERO, 100),
            Err(AccountError::ZeroWithdrawalAmount)
        );
        for _ in 0..MAX_PENDING_VAULT_WITHDRAWALS {
            vault
                .queue_withdrawal(dest, Amount::from_bits(1), 100)
                .unwrap();
        }
        assert_eq!(vault.pending.len(), MAX_PENDING_VAULT_WITHDRAWALS);
        assert_eq!(
            vault.queue_withdrawal(dest, Amount::from_bits(1), 100),
            Err(AccountError::PendingWithdrawalLimitExceeded {
                max_pending: MAX_PENDING_VAULT_WITHDRAWALS,
            })
        );
        // Once matured and released, new withdrawals can be queued again:
        assert_eq!(
            vault.release_matured(60_100).len(),
            MAX_PENDING_VAULT_WITHDRAWALS
        );
        assert!(
            vault
                .queue_withdrawal(dest, Amount::from_bits(1), 60_200)
                .is_ok()
        );
    }

    #[test]
    fn supply_floor_burn_guard_and_pocket_self_rescue_to_vault() {
        let fee = Amount::from_bits(1_000);
        let floor = Amount::from_credits(100_000_000).unwrap();

        // Above floor: standard 700 / 150 / 150 split:
        let normal = FeeSplit::compute_with_supply_guard(
            fee,
            Amount::from_credits(150_000_000).unwrap(),
            floor,
        );
        assert_eq!(normal.worker_reward.bits(), 700);
        assert_eq!(normal.endurance_deposit.bits(), 150);
        assert_eq!(normal.burned.bits(), 150);

        // Below floor: worker still gets 700 (30% anti-spam haircut intact), burn recycles to endurance:
        let guarded = FeeSplit::compute_with_supply_guard(
            fee,
            Amount::from_credits(80_000_000).unwrap(),
            floor,
        );
        assert_eq!(guarded.worker_reward.bits(), 700);
        assert_eq!(guarded.endurance_deposit.bits(), 300);
        assert_eq!(guarded.burned.bits(), 0);

        // Pocket with tiny historical `daily_limit` (5 bits < 100-bit future fee) cannot `spend_fast`
        // externally, yet CAN `rescue_to_own_vault` without bricking:
        let mut pocket = PocketState::new(Amount::from_bits(50_000), Amount::from_bits(5));
        assert!(matches!(
            pocket.spend_fast(Amount::from_bits(1_000), 0, 1),
            Err(AccountError::DailyPocketLimitExceeded { .. })
        ));
        pocket
            .rescue_to_own_vault(Amount::from_bits(49_900), Amount::from_bits(100), 0)
            .expect("self-rescue to own vault bypasses stale daily_limit");
        assert_eq!(pocket.balance, Amount::ZERO);
        assert_eq!(pocket.nonce, 1);

        // Elastic 1-bit fee floor (#5) decays smoothly all the way to 1 bit when utilization < 25%:
        let mut elastic = DynamicFeeController::new_elastic_1bit_floor();
        for _ in 0..120 {
            elastic.on_window_utilization(500);
        }
        assert_eq!(elastic.base_fee(), Amount::from_bits(1));

        // Versioned StateCommitment envelopes (#14) roundtrip cleanly at 256, 384, and 512 bits:
        for env in [
            StateCommitment::V1_256(Hash32::from_bytes([0x11; 32])),
            StateCommitment::V2_384([0x22; 48]),
            StateCommitment::V3_512([0x33; 64]),
        ] {
            assert_eq!(StateCommitment::from_bytes(&env.to_bytes()), Some(env));
        }
        assert_eq!(StateCommitment::from_bytes(&[99, 0]), None);
    }
}
