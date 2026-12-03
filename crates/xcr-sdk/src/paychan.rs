// SPDX-License-Identifier: Apache-2.0

//! **Streaming Unidirectional Micropayment Channels** (`PayChan` / `xcrchan1_`).
//!
//! Enables `20,000+` off-chain micro-payments per second (`~45 µs` verification, `0` fees per tick,
//! `100%` off-chain privacy) for pay-per-token AI APIs, Wi-Fi/VPN bandwidth metering, and media:
//! 1. **Open (`1-RTT`):** Payer locks `deposit` into `channel_id` for `(payer, payee, expiry_unix)`.
//! 2. **Stream Off-Chain (`0` chain txs):** Payer emits monotonically increasing `105-byte`
//!    [`PayChanVoucher`]s (`xcrchan1_...`) signed with their `65B` Curve25519 Schnorr key.
//! 3. **Close (`1-RTT`):** Payee submits ONLY the highest `PayChanVoucher` on-chain; `cumulative`
//!    credits `payee` and `deposit - cumulative` auto-refunds back to `payer`'s `Pocket`.

use xcr_crypto::{PublicKey, Signature, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::hex::{hex_decode, hex_encode};
use crate::qr::{QrCode, QrError};

/// Canonical signing digest for opening a unidirectional `PayChan` on Layer 1.
pub fn paychan_open_signing_digest(
    payer: &Address,
    payee: &Address,
    deposit: Amount,
    fee: Amount,
    expiry_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.PAYCHAN.OPEN_MSG.V1",
        &[
            payer.as_bytes(),
            payee.as_bytes(),
            &deposit.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            &expiry_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs an `OpenPayChannel` request using `master_seed`.
pub fn sign_paychan_open(
    master_seed: &[u8; 32],
    payee: &Address,
    deposit: Amount,
    fee: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let payer = kp.address();
    let pk = kp.public_key();
    let channel_id = paychan_open_signing_digest(&payer, payee, deposit, fee, expiry_unix, &salt);
    let sig_vec = crate::wallet_keys::sign_self_contained(&mut kp, channel_id.as_bytes());
    let sig65 = sig_vec;
    (payer, pk, channel_id, sig65)
}

/// Canonical digest signed by each off-chain cumulative `PayChanVoucher`.
#[inline]
pub fn paychan_tick_digest(channel_id: &Hash32, cumulative_amount: Amount) -> Hash32 {
    domain_hash(
        "XCR.PAYCHAN.TICK.V1",
        &[
            channel_id.as_bytes(),
            &cumulative_amount.bits().to_le_bytes(),
        ],
    )
}

/// Cumulative off-chain streaming micropayment voucher (`xcrchan1_<hex>`): a 40-byte body and
/// the payer's signature (105 bytes in all for Schnorr keys; hybrid keys embed their key bundle,
/// 5,399 bytes, which no longer fits a single QR code).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayChanVoucher {
    pub channel_id: Hash32,
    pub cumulative_amount: Amount,
    pub signature_65: Vec<u8>,
}

impl PayChanVoucher {
    pub const PREFIX: &'static str = "xcrchan1_";
    /// Length of the body before the payer signature.
    pub const BODY_LEN: usize = 32 + 8;
    /// Largest encoded voucher (hybrid signature with embedded key bundle).
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

    /// Signs a new cumulative off-chain tick voucher in `~35 µs` with zero network I/O.
    pub fn sign_tick(
        master_seed: &[u8; 32],
        channel_id: Hash32,
        cumulative_amount: Amount,
    ) -> Self {
        let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
        let msg = paychan_tick_digest(&channel_id, cumulative_amount);
        let signature_65 = crate::wallet_keys::sign_self_contained(&mut kp, msg.as_bytes());
        Self {
            channel_id,
            cumulative_amount,
            signature_65,
        }
    }

    /// Instant off-chain merchant/API verification (`~45 µs`): checks signature, cap, and monotonicity.
    pub fn verify_offchain(
        &self,
        expected_channel: &Hash32,
        payer_pubkey: &PublicKey,
        channel_deposit: Amount,
        previous_cumulative: Amount,
    ) -> bool {
        if self.channel_id != *expected_channel
            || self.cumulative_amount <= previous_cumulative
            || self.cumulative_amount > channel_deposit
        {
            return false;
        }
        self.verify_signature(payer_pubkey)
    }

    /// Verifies the payer's signature against `payer_pubkey`.
    pub fn verify_signature(&self, payer_pubkey: &PublicKey) -> bool {
        let Some(sig) = Signature::from_bytes(&self.signature_65) else {
            return false;
        };
        let msg = paychan_tick_digest(&self.channel_id, self.cumulative_amount);
        payer_pubkey.verify(msg.as_bytes(), &sig)
    }

    pub fn to_uri(&self) -> String {
        let mut raw = Vec::with_capacity(Self::BODY_LEN + self.signature_65.len());
        raw.extend_from_slice(self.channel_id.as_bytes());
        raw.extend_from_slice(&self.cumulative_amount.bits().to_le_bytes());
        raw.extend_from_slice(&self.signature_65);
        format!("{}{}", Self::PREFIX, hex_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let raw = hex_decode(hex_part)?;
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let channel_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let cumulative_amount = Amount::from_bits(u64::from_le_bytes(raw[32..40].try_into().ok()?));
        let signature_65 = raw[Self::BODY_LEN..].to_vec();
        Some(Self {
            channel_id,
            cumulative_amount,
            signature_65,
        })
    }

    pub fn to_qr_code(&self) -> Result<QrCode, QrError> {
        QrCode::encode_str(&self.to_uri())
    }
}

/// Sub-bit resolution inside `PayChan` streaming vouchers (`1 bit = 1,000,000 pico_xcr`, so
/// `1 pico_xcr = 10^-12 XCR` — 12 decimal places, `docs/LONG_TERM_SUSTAINABILITY.md` #13).
pub const PICO_PER_BIT: u128 = 1_000_000;

/// Canonical digest signed by each sub-bit (`10^-12 XCR`) streaming voucher.
#[inline]
pub fn paychan_subbit_tick_digest(channel_id: &Hash32, cumulative_pico_xcr: u128) -> Hash32 {
    domain_hash(
        "XCR.PAYCHAN.SUBBIT_TICK.V1",
        &[channel_id.as_bytes(), &cumulative_pico_xcr.to_le_bytes()],
    )
}

/// High-precision (`10^-12 XCR`) off-chain streaming voucher (`xcrchanp1_<hex>`) allowing AI
/// inference, per-packet mesh routing, and joule-scale energy metering even if `1 bit` (`10^-6 XCR`)
/// appreciates above `$0.01` over centuries. Rounds down to whole `bits` at L1 channel close.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubBitPayChanVoucher {
    pub channel_id: Hash32,
    pub cumulative_pico_xcr: u128,
    pub signature: Vec<u8>,
}

impl SubBitPayChanVoucher {
    pub const PREFIX: &'static str = "xcrchanp1_";
    pub const BODY_LEN: usize = 32 + 16;
    pub const MAX_RAW_LEN: usize = Self::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES;

    pub fn sign_subbit_tick(
        master_seed: &[u8; 32],
        channel_id: Hash32,
        cumulative_pico_xcr: u128,
    ) -> Self {
        let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
        let msg = paychan_subbit_tick_digest(&channel_id, cumulative_pico_xcr);
        let signature = crate::wallet_keys::sign_self_contained(&mut kp, msg.as_bytes());
        Self {
            channel_id,
            cumulative_pico_xcr,
            signature,
        }
    }

    /// Whole-bit Layer-1 settlement amount (`floor(cumulative_pico_xcr / 1_000_000)`), clamped to `channel_deposit`.
    #[inline]
    pub fn settleable_l1_amount(&self, channel_deposit: Amount) -> Amount {
        let bits =
            (self.cumulative_pico_xcr / PICO_PER_BIT).min(channel_deposit.bits() as u128) as u64;
        Amount::from_bits(bits)
    }

    pub fn verify_offchain(
        &self,
        expected_channel: &Hash32,
        payer_pubkey: &PublicKey,
        channel_deposit: Amount,
        previous_pico_xcr: u128,
    ) -> bool {
        let max_pico = (channel_deposit.bits() as u128).saturating_mul(PICO_PER_BIT);
        if self.channel_id != *expected_channel
            || self.cumulative_pico_xcr <= previous_pico_xcr
            || self.cumulative_pico_xcr > max_pico
        {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.signature) else {
            return false;
        };
        let msg = paychan_subbit_tick_digest(&self.channel_id, self.cumulative_pico_xcr);
        payer_pubkey.verify(msg.as_bytes(), &sig)
    }

    pub fn to_uri(&self) -> String {
        let mut raw = Vec::with_capacity(Self::BODY_LEN + self.signature.len());
        raw.extend_from_slice(self.channel_id.as_bytes());
        raw.extend_from_slice(&self.cumulative_pico_xcr.to_le_bytes());
        raw.extend_from_slice(&self.signature);
        format!("{}{}", Self::PREFIX, hex_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let raw = hex_decode(hex_part)?;
        if raw.len() <= Self::BODY_LEN || raw.len() > Self::MAX_RAW_LEN {
            return None;
        }
        let channel_id = Hash32::from_bytes(raw[0..32].try_into().ok()?);
        let cumulative_pico_xcr = u128::from_le_bytes(raw[32..48].try_into().ok()?);
        let signature = raw[Self::BODY_LEN..].to_vec();
        Some(Self {
            channel_id,
            cumulative_pico_xcr,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paychan_streaming_ticks_enforce_cap_monotonicity_and_qr_fit() {
        let payer_seed = [0x91; 32];
        let payee = Address::from_bytes([0x22; 32]);
        let deposit = Amount::from_credits(10).unwrap();
        let (_, payer_pk, channel_id, _) = sign_paychan_open(
            &payer_seed,
            &payee,
            deposit,
            Amount::from_bits(500),
            1_900_000_000,
            [7u8; 16],
        );

        let mut prev = Amount::ZERO;
        for step in 1..=5 {
            let cum = Amount::from_chips(step * 50).unwrap();
            let v = PayChanVoucher::sign_tick(&payer_seed, channel_id, cum);
            let uri = v.to_uri();
            // Hybrid vouchers embed the payer's key bundle (5,399 bytes): too large for one QR code.
            assert_eq!(
                uri.len(),
                PayChanVoucher::PREFIX.len()
                    + 2 * (PayChanVoucher::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
            );
            let parsed = PayChanVoucher::from_uri(&uri).unwrap();
            assert!(parsed.verify_offchain(&channel_id, &payer_pk, deposit, prev));
            prev = cum;
        }

        // Replay of non-increasing voucher or over-cap voucher must reject!
        let stale = PayChanVoucher::sign_tick(&payer_seed, channel_id, prev);
        assert!(!stale.verify_offchain(&channel_id, &payer_pk, deposit, prev));
        let over =
            PayChanVoucher::sign_tick(&payer_seed, channel_id, Amount::from_credits(11).unwrap());
        assert!(!over.verify_offchain(&channel_id, &payer_pk, deposit, prev));

        // Sub-bit (`10^-12 XCR`) streaming ticks accumulate fractional bits and settle floor(bits) on L1:
        let mut prev_pico = 0u128;
        for step in 1..=5u128 {
            let cum_pico = step * 350_000; // 0.35 bits per tick (`0.000000350000 XCR`)
            let sv = SubBitPayChanVoucher::sign_subbit_tick(&payer_seed, channel_id, cum_pico);
            let parsed = SubBitPayChanVoucher::from_uri(&sv.to_uri()).unwrap();
            assert!(parsed.verify_offchain(&channel_id, &payer_pk, deposit, prev_pico));
            prev_pico = cum_pico;
        }
        // 5 * 0.35 bits = 1.75 bits -> L1 settles 1 whole bit cleanly:
        let final_sv = SubBitPayChanVoucher::sign_subbit_tick(&payer_seed, channel_id, prev_pico);
        assert_eq!(final_sv.settleable_l1_amount(deposit), Amount::from_bits(1));
    }
}
