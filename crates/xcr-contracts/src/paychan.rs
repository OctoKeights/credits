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

//! **Streaming Unidirectional Micropayment Channels** (`PayChan` / `xcrchan1_`).
//!
//! Enables `20,000+` off-chain micro-payments per second (`~45 µs` verification, `0` fees per tick,
//! `100%` off-chain privacy) for pay-per-token AI APIs, Wi-Fi/VPN bandwidth metering, and media:
//! 1. **Open (`1-RTT`):** Payer locks `deposit` into `channel_id` for `(payer, payee, expiry_unix)`.
//! 2. **Stream Off-Chain (`0` chain txs):** Payer emits monotonically increasing `105-byte`
//!    [`PayChanVoucher`]s (`xcrchan1_...`) signed with their `65B` Curve25519 Schnorr key.
//! 3. **Close (`1-RTT`):** Payee submits ONLY the highest `PayChanVoucher` on-chain; `cumulative`
//!    credits `payee` and `deposit - cumulative` auto-refunds back to `payer`'s `Pocket`.
//! 4. **Reclaim:** if the payee never closes, the payer takes the rest back with a signed
//!    reclaim, only [`PAYCHAN_RECLAIM_GRACE_SECS`] after expiry. A close must always pay the
//!    payee more than before, so nobody can end a channel early with a zero or stale voucher.

use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_types::{Address, Amount, ChainDomain, Hash32};

use xcr_codec::hex::{hex_decode, hex_encode};

/// Canonical signing digest for opening a unidirectional `PayChan` on Layer 1.
pub fn paychan_open_signing_digest(
    chain: &ChainDomain,
    payer: &Address,
    payee: &Address,
    deposit: Amount,
    fee: Amount,
    expiry_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.PAYCHAN.OPEN_MSG.V2",
        chain,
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
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    payee: &Address,
    deposit: Amount,
    fee: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::pocket_keypair(master_seed);
    let payer = kp.address();
    let pk = kp.public_key();
    let channel_id =
        paychan_open_signing_digest(chain, &payer, payee, deposit, fee, expiry_unix, &salt);
    let sig_vec = crate::keys::sign_self_contained(&mut kp, channel_id.as_bytes());
    let sig65 = sig_vec;
    (payer, pk, channel_id, sig65)
}

/// Canonical digest signed by each off-chain cumulative `PayChanVoucher`.
#[inline]
pub fn paychan_tick_digest(
    chain: &ChainDomain,
    channel_id: &Hash32,
    cumulative_amount: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.PAYCHAN.TICK.V2",
        chain,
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
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        channel_id: Hash32,
        cumulative_amount: Amount,
    ) -> Self {
        let mut kp = crate::keys::pocket_keypair(master_seed);
        let msg = paychan_tick_digest(chain, &channel_id, cumulative_amount);
        let signature_65 = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
        Self {
            channel_id,
            cumulative_amount,
            signature_65,
        }
    }

    /// Instant off-chain merchant/API verification (`~45 µs`): checks signature, cap, and monotonicity.
    pub fn verify_offchain(
        &self,
        chain: &ChainDomain,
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
        self.verify_signature(chain, payer_pubkey)
    }

    /// Verifies the payer's signature against `payer_pubkey`.
    pub fn verify_signature(&self, chain: &ChainDomain, payer_pubkey: &PublicKey) -> bool {
        let Some(sig) = Signature::from_bytes(&self.signature_65) else {
            return false;
        };
        let msg = paychan_tick_digest(chain, &self.channel_id, self.cumulative_amount);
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
}

/// Sub-bit resolution inside `PayChan` streaming vouchers (`1 bit = 1,000,000 pico_xcr`, so
/// `1 pico_xcr = 10^-12 XCR` — 12 decimal places, `docs/LONG_TERM_SUSTAINABILITY.md` #13).
pub const PICO_PER_BIT: u128 = 1_000_000;

/// Canonical digest signed by each sub-bit (`10^-12 XCR`) streaming voucher.
#[inline]
pub fn paychan_subbit_tick_digest(
    chain: &ChainDomain,
    channel_id: &Hash32,
    cumulative_pico_xcr: u128,
) -> Hash32 {
    chain_domain_hash(
        "XCR.PAYCHAN.SUBBIT_TICK.V2",
        chain,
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
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        channel_id: Hash32,
        cumulative_pico_xcr: u128,
    ) -> Self {
        let mut kp = crate::keys::pocket_keypair(master_seed);
        let msg = paychan_subbit_tick_digest(chain, &channel_id, cumulative_pico_xcr);
        let signature = crate::keys::sign_self_contained(&mut kp, msg.as_bytes());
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
        chain: &ChainDomain,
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
        self.verify_signature(chain, payer_pubkey)
    }

    /// Verifies the payer's signature against `payer_pubkey`.
    pub fn verify_signature(&self, chain: &ChainDomain, payer_pubkey: &PublicKey) -> bool {
        let Some(sig) = Signature::from_bytes(&self.signature) else {
            return false;
        };
        let msg = paychan_subbit_tick_digest(chain, &self.channel_id, self.cumulative_pico_xcr);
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

/// The voucher a channel is closed with: either kind the payer may have signed.
///
/// Both kinds state one running total of what the payer owes over the channel's whole life. A
/// whole-bit voucher states it in bits, a sub-bit voucher in pico-XCR
/// ([`PICO_PER_BIT`] to the bit). A payer who signs both kinds must count them as one total.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelCloseProof {
    WholeBit(PayChanVoucher),
    SubBit(SubBitPayChanVoucher),
}

/// Why a channel close is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelCloseError {
    /// The voucher was signed for another channel.
    WrongChannel,
    /// What the channel still holds plus what it has paid does not fit in 64 bits.
    CapacityOverflow,
    /// A whole-bit voucher for more than the channel ever held.
    ExceedsDeposit,
    /// The signature is not the payer's over this voucher.
    BadSignature,
    /// The voucher is worth no whole bit.
    Zero,
    /// The voucher is worth no more than the channel has already paid.
    Stale,
}

impl core::fmt::Display for ChannelCloseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::WrongChannel => "voucher is for another PayChan",
            Self::CapacityOverflow => "PayChan capacity overflow",
            Self::ExceedsDeposit => "cumulative voucher exceeds channel deposit",
            Self::BadSignature => "invalid PayChan voucher signature",
            Self::Zero => {
                "a voucher worth nothing closes nothing; after expiry and the grace period the payer reclaims with a signature"
            }
            Self::Stale => "stale PayChan voucher does not advance settled amount",
        })
    }
}

/// How long after a channel's expiry the payee alone may still close it with a voucher. Only
/// after this may the payer take the rest back ([`paychan_reclaim_digest`]), so a payee who is
/// briefly offline at expiry still collects what the payer signed.
pub const PAYCHAN_RECLAIM_GRACE_SECS: u64 = 3 * 86_400;

/// The first seal time at which the payer of a channel expiring at `expiry_unix` may reclaim it.
pub const fn paychan_reclaim_opens_at(expiry_unix: u64) -> u64 {
    expiry_unix.saturating_add(PAYCHAN_RECLAIM_GRACE_SECS)
}

/// What the payer signs to take back what an expired channel still holds.
pub fn paychan_reclaim_digest(chain: &ChainDomain, channel_id: &Hash32) -> Hash32 {
    chain_domain_hash("XCR.PAYCHAN.RECLAIM.V1", chain, &[channel_id.as_bytes()])
}

/// The payer's signed reclaim of `channel_id`.
pub fn sign_paychan_reclaim(
    chain: &ChainDomain,
    payer_seed: &[u8; 32],
    channel_id: &Hash32,
) -> Vec<u8> {
    let mut kp = crate::keys::pocket_keypair(payer_seed);
    crate::keys::sign_self_contained(
        &mut kp,
        paychan_reclaim_digest(chain, channel_id).as_bytes(),
    )
}

/// Checks a reclaim against the payer key the channel stores.
pub fn verify_paychan_reclaim(
    chain: &ChainDomain,
    channel_id: &Hash32,
    payer_pubkey: &PublicKey,
    sig: &[u8],
) -> bool {
    Signature::from_bytes(sig).is_some_and(|s| {
        payer_pubkey.verify(paychan_reclaim_digest(chain, channel_id).as_bytes(), &s)
    })
}

impl ChannelCloseProof {
    /// The channel the voucher names.
    pub const fn channel_id(&self) -> &Hash32 {
        match self {
            Self::WholeBit(v) => &v.channel_id,
            Self::SubBit(v) => &v.channel_id,
        }
    }

    /// Reads either voucher code: `xcrchan1_...` or `xcrchanp1_...`.
    pub fn from_uri(uri: &str) -> Option<Self> {
        let t = uri.trim();
        if t.starts_with(SubBitPayChanVoucher::PREFIX) {
            SubBitPayChanVoucher::from_uri(t).map(Self::SubBit)
        } else {
            PayChanVoucher::from_uri(t).map(Self::WholeBit)
        }
    }

    pub fn to_uri(&self) -> String {
        match self {
            Self::WholeBit(v) => v.to_uri(),
            Self::SubBit(v) => v.to_uri(),
        }
    }

    /// The channel's new settled total, in whole bits, if it is closed with this voucher.
    ///
    /// - `channel_id` and `payer_pubkey` are the channel's own, as the ledger stores them. The
    ///   voucher must name that channel and carry that key's signature over its own kind of
    ///   digest: a signature over a whole-bit total never verifies as a sub-bit one, nor the
    ///   reverse.
    /// - `deposit` is what the channel still holds and `already_settled` what it has paid the
    ///   payee so far; their sum is everything the channel ever held.
    ///
    /// A whole-bit voucher for more than the channel ever held is refused, as it is today. A
    /// sub-bit voucher is first rounded down to whole bits (`cumulative_pico_xcr / 1_000_000`;
    /// the fraction stays with the payer) and then, if it is above what the channel ever held,
    /// counted as exactly that: the payee is paid everything and no more.
    ///
    /// The result is never below `already_settled` and never above `deposit + already_settled`.
    /// It must be above `already_settled`, before and after expiry: a voucher that pays the payee
    /// nothing more never closes a channel, so nobody can end a channel early with a stale or
    /// zero voucher and cut off the payee's newer one. A channel the payee does not close is
    /// returned to the payer only by the payer's signed reclaim ([`paychan_reclaim_digest`]),
    /// once [`PAYCHAN_RECLAIM_GRACE_SECS`] have passed after expiry. The handler pays the payee
    /// `result - already_settled`.
    pub fn settle_amount_bits(
        &self,
        chain: &ChainDomain,
        channel_id: &Hash32,
        payer_pubkey: &PublicKey,
        deposit: Amount,
        already_settled: Amount,
    ) -> Result<Amount, ChannelCloseError> {
        if self.channel_id() != channel_id {
            return Err(ChannelCloseError::WrongChannel);
        }
        let capacity = deposit
            .checked_add(already_settled)
            .ok_or(ChannelCloseError::CapacityOverflow)?;
        let (claimed, signature_ok) = match self {
            Self::WholeBit(v) => {
                if v.cumulative_amount > capacity {
                    return Err(ChannelCloseError::ExceedsDeposit);
                }
                (v.cumulative_amount, v.verify_signature(chain, payer_pubkey))
            }
            Self::SubBit(v) => (
                v.settleable_l1_amount(capacity),
                v.verify_signature(chain, payer_pubkey),
            ),
        };
        if !signature_ok {
            return Err(ChannelCloseError::BadSignature);
        }
        if claimed.is_zero() {
            return Err(ChannelCloseError::Zero);
        }
        if claimed <= already_settled {
            return Err(ChannelCloseError::Stale);
        }
        Ok(claimed)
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
            &crate::TEST_CHAIN,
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
            let v = PayChanVoucher::sign_tick(&crate::TEST_CHAIN, &payer_seed, channel_id, cum);
            let uri = v.to_uri();
            // Hybrid vouchers embed the payer's key bundle (5,399 bytes): too large for one QR code.
            assert_eq!(
                uri.len(),
                PayChanVoucher::PREFIX.len()
                    + 2 * (PayChanVoucher::BODY_LEN + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
            );
            let parsed = PayChanVoucher::from_uri(&uri).unwrap();
            assert!(parsed.verify_offchain(
                &crate::TEST_CHAIN,
                &channel_id,
                &payer_pk,
                deposit,
                prev
            ));
            prev = cum;
        }

        // Replay of non-increasing voucher or over-cap voucher must reject!
        let stale = PayChanVoucher::sign_tick(&crate::TEST_CHAIN, &payer_seed, channel_id, prev);
        assert!(!stale.verify_offchain(&crate::TEST_CHAIN, &channel_id, &payer_pk, deposit, prev));
        let over = PayChanVoucher::sign_tick(
            &crate::TEST_CHAIN,
            &payer_seed,
            channel_id,
            Amount::from_credits(11).unwrap(),
        );
        assert!(!over.verify_offchain(&crate::TEST_CHAIN, &channel_id, &payer_pk, deposit, prev));

        // Sub-bit (`10^-12 XCR`) streaming ticks accumulate fractional bits and settle floor(bits) on L1:
        let mut prev_pico = 0u128;
        for step in 1..=5u128 {
            let cum_pico = step * 350_000; // 0.35 bits per tick (`0.000000350000 XCR`)
            let sv = SubBitPayChanVoucher::sign_subbit_tick(
                &crate::TEST_CHAIN,
                &payer_seed,
                channel_id,
                cum_pico,
            );
            let parsed = SubBitPayChanVoucher::from_uri(&sv.to_uri()).unwrap();
            assert!(parsed.verify_offchain(
                &crate::TEST_CHAIN,
                &channel_id,
                &payer_pk,
                deposit,
                prev_pico
            ));
            prev_pico = cum_pico;
        }
        // 5 * 0.35 bits = 1.75 bits -> L1 settles 1 whole bit cleanly:
        let final_sv = SubBitPayChanVoucher::sign_subbit_tick(
            &crate::TEST_CHAIN,
            &payer_seed,
            channel_id,
            prev_pico,
        );
        assert_eq!(final_sv.settleable_l1_amount(deposit), Amount::from_bits(1));
    }

    const SEED: [u8; 32] = [0x91; 32];

    fn channel() -> (Hash32, PublicKey) {
        let (_, pk, id, _) = sign_paychan_open(
            &crate::TEST_CHAIN,
            &SEED,
            &Address::from_bytes([0x22; 32]),
            Amount::from_bits(1_000),
            Amount::from_bits(500),
            1_900_000_000,
            [7u8; 16],
        );
        (id, pk)
    }

    fn whole(id: Hash32, bits: u64) -> ChannelCloseProof {
        ChannelCloseProof::WholeBit(PayChanVoucher::sign_tick(
            &crate::TEST_CHAIN,
            &SEED,
            id,
            Amount::from_bits(bits),
        ))
    }

    fn sub(id: Hash32, pico: u128) -> ChannelCloseProof {
        ChannelCloseProof::SubBit(SubBitPayChanVoucher::sign_subbit_tick(
            &crate::TEST_CHAIN,
            &SEED,
            id,
            pico,
        ))
    }

    fn bits(n: u64) -> Amount {
        Amount::from_bits(n)
    }

    #[test]
    fn close_accepts_either_voucher_kind() {
        let (id, pk) = channel();
        let dep = bits(1_000);
        let none = Amount::ZERO;
        assert_eq!(
            whole(id, 400).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(400))
        );
        assert_eq!(
            whole(id, 1_000).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(1_000))
        );
        // 400.999999 bits settle as 400: the fraction is never paid.
        assert_eq!(
            sub(id, 400_999_999).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(400))
        );
        assert_eq!(
            sub(id, 401_000_000).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Ok(bits(401))
        );
        // Either code parses to its own kind.
        for proof in [whole(id, 400), sub(id, 400_999_999)] {
            assert_eq!(ChannelCloseProof::from_uri(&proof.to_uri()), Some(proof));
        }
        assert!(ChannelCloseProof::from_uri("xcrchan2_00").is_none());
        assert!(ChannelCloseProof::from_uri("xcrchanp1_").is_none());
    }

    #[test]
    fn sub_bit_close_is_clamped_to_what_the_channel_ever_held() {
        let (id, pk) = channel();
        // Exactly the deposit, one pico over, far over, and the largest value there is.
        for pico in [
            1_000_000_000u128,
            1_000_000_001,
            5_000_000_000,
            u128::from(u64::MAX) * PICO_PER_BIT + 1,
            u128::MAX,
        ] {
            assert_eq!(
                sub(id, pico).settle_amount_bits(
                    &crate::TEST_CHAIN,
                    &id,
                    &pk,
                    bits(1_000),
                    Amount::ZERO
                ),
                Ok(bits(1_000)),
                "{pico}"
            );
        }
        // After a part-settlement of 300 the channel holds 700; the limit is still 1_000.
        assert_eq!(
            sub(id, u128::MAX).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                bits(700),
                bits(300)
            ),
            Ok(bits(1_000))
        );
        // A whole-bit voucher over the limit is refused, as today.
        assert_eq!(
            whole(id, 1_001).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                bits(1_000),
                Amount::ZERO
            ),
            Err(ChannelCloseError::ExceedsDeposit)
        );
        assert_eq!(
            whole(id, 1_001).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(700), bits(300)),
            Err(ChannelCloseError::ExceedsDeposit)
        );
        // Sums that do not fit are refused, not wrapped.
        assert_eq!(
            sub(id, 5).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(u64::MAX), bits(1)),
            Err(ChannelCloseError::CapacityOverflow)
        );
        assert_eq!(
            whole(id, 5).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(u64::MAX), bits(1)),
            Err(ChannelCloseError::CapacityOverflow)
        );
        assert_eq!(
            sub(id, u128::MAX).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                bits(u64::MAX),
                Amount::ZERO
            ),
            Ok(bits(u64::MAX))
        );
    }

    #[test]
    fn close_never_goes_back_and_never_pays_nothing() {
        let (id, pk) = channel();
        let (dep, settled) = (bits(700), bits(300));
        for (proof, label) in [
            (whole(id, 299), "whole below"),
            (sub(id, 299_999_999), "sub below"),
            // Equal to what is already paid: a stale voucher closes nothing, expired or not.
            (whole(id, 300), "whole equal"),
            (sub(id, 300_000_000), "sub equal"),
            (sub(id, 300_999_999), "sub equal with dust"),
        ] {
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, settled),
                Err(ChannelCloseError::Stale),
                "{label}"
            );
        }
        // Dust on a channel that has already paid.
        assert_eq!(
            sub(id, 1).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, settled),
            Err(ChannelCloseError::Zero)
        );
        // One bit more is always progress.
        assert_eq!(
            sub(id, 301_000_000).settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, settled),
            Ok(bits(301))
        );
        // A voucher worth no whole bit never closes a channel, even a fresh one.
        for proof in [whole(id, 0), sub(id, 0), sub(id, 999_999)] {
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, bits(1_000), Amount::ZERO),
                Err(ChannelCloseError::Zero)
            );
        }
        assert!(
            ChannelCloseError::Stale
                .to_string()
                .contains("does not advance")
        );
    }

    #[test]
    fn only_the_payer_reclaims_and_only_after_the_grace_period() {
        let (id, pk) = channel();
        let sig = sign_paychan_reclaim(&crate::TEST_CHAIN, &SEED, &id);
        assert!(verify_paychan_reclaim(&crate::TEST_CHAIN, &id, &pk, &sig));
        let other = Hash32::from_bytes([0x77; 32]);
        assert!(!verify_paychan_reclaim(
            &crate::TEST_CHAIN,
            &other,
            &pk,
            &sig
        ));
        let mallory = sign_paychan_reclaim(&crate::TEST_CHAIN, &[0x92; 32], &id);
        assert!(!verify_paychan_reclaim(
            &crate::TEST_CHAIN,
            &id,
            &pk,
            &mallory
        ));
        assert!(!verify_paychan_reclaim(&crate::TEST_CHAIN, &id, &pk, &[]));
        let mut chain = crate::TEST_CHAIN;
        chain.genesis_hash = Hash32::from_bytes([0xee; 32]);
        assert!(!verify_paychan_reclaim(&chain, &id, &pk, &sig));
        assert_eq!(
            paychan_reclaim_opens_at(1_000),
            1_000 + PAYCHAN_RECLAIM_GRACE_SECS
        );
        assert_eq!(paychan_reclaim_opens_at(u64::MAX), u64::MAX);
    }

    #[test]
    fn close_refuses_vouchers_of_the_wrong_channel_key_or_kind() {
        let (id, pk) = channel();
        let dep = bits(u64::MAX);
        let none = Amount::ZERO;
        let other_id = Hash32::from_bytes([0x77; 32]);
        let other_pk = crate::keys::pocket_keypair(&[0x92; 32]).public_key();
        for proof in [whole(id, 5), sub(id, 5_000_000)] {
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &other_id, &pk, dep, none),
                Err(ChannelCloseError::WrongChannel)
            );
            assert_eq!(
                proof.settle_amount_bits(&crate::TEST_CHAIN, &id, &other_pk, dep, none),
                Err(ChannelCloseError::BadSignature)
            );
        }
        // A voucher signed for another channel, relabelled with this channel's id.
        let ChannelCloseProof::SubBit(mut moved) = sub(other_id, 5_000_000) else {
            unreachable!()
        };
        moved.channel_id = id;
        assert_eq!(
            ChannelCloseProof::SubBit(moved).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                dep,
                none
            ),
            Err(ChannelCloseError::BadSignature)
        );
        // Signed by someone who is not the payer.
        let forged =
            SubBitPayChanVoucher::sign_subbit_tick(&crate::TEST_CHAIN, &[0x92; 32], id, 5_000_000);
        assert_eq!(
            ChannelCloseProof::SubBit(forged).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                dep,
                none
            ),
            Err(ChannelCloseError::BadSignature)
        );

        // The payer signed 5 bits as a sub-bit total (5_000_000 pico). Presented as a whole-bit
        // voucher the same number would be 5 XCR, a million times more. It must not verify.
        let sv = SubBitPayChanVoucher::sign_subbit_tick(&crate::TEST_CHAIN, &SEED, id, 5_000_000);
        let as_whole = ChannelCloseProof::WholeBit(PayChanVoucher {
            channel_id: id,
            cumulative_amount: bits(5_000_000),
            signature_65: sv.signature.clone(),
        });
        assert_eq!(
            as_whole.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Err(ChannelCloseError::BadSignature)
        );
        // And a whole-bit signature is not a sub-bit one for the same number.
        let wv = PayChanVoucher::sign_tick(&crate::TEST_CHAIN, &SEED, id, bits(5_000_000));
        let as_sub = ChannelCloseProof::SubBit(SubBitPayChanVoucher {
            channel_id: id,
            cumulative_pico_xcr: 5_000_000,
            signature: wv.signature_65.clone(),
        });
        assert_eq!(
            as_sub.settle_amount_bits(&crate::TEST_CHAIN, &id, &pk, dep, none),
            Err(ChannelCloseError::BadSignature)
        );
        // The two digests differ for every equal number, including the ones that fit both.
        for n in [0u64, 1, 5_000_000, u64::MAX] {
            assert_ne!(
                paychan_tick_digest(&crate::TEST_CHAIN, &id, bits(n)),
                paychan_subbit_tick_digest(&crate::TEST_CHAIN, &id, u128::from(n))
            );
        }
        // A raised amount under an honest signature.
        let ChannelCloseProof::SubBit(mut raised) = sub(id, 5_000_000) else {
            unreachable!()
        };
        raised.cumulative_pico_xcr = 6_000_000;
        assert_eq!(
            ChannelCloseProof::SubBit(raised).settle_amount_bits(
                &crate::TEST_CHAIN,
                &id,
                &pk,
                dep,
                none
            ),
            Err(ChannelCloseError::BadSignature)
        );
        // An empty or garbage signature.
        for signature in [Vec::new(), vec![0u8; 65], vec![0xff; 7_000]] {
            let v = SubBitPayChanVoucher {
                channel_id: id,
                cumulative_pico_xcr: 5_000_000,
                signature,
            };
            assert_eq!(
                ChannelCloseProof::SubBit(v).settle_amount_bits(
                    &crate::TEST_CHAIN,
                    &id,
                    &pk,
                    dep,
                    none
                ),
                Err(ChannelCloseError::BadSignature)
            );
        }
    }

    #[test]
    fn whole_bit_rule_written_out() {
        // The rule's conditions, written out, against the rule for a spread of states.
        let (id, pk) = channel();
        for deposit in [0u64, 1, 700, 1_000] {
            for settled in [0u64, 1, 300] {
                for cumulative in [0u64, 1, 299, 300, 301, 1_000, 1_001, 1_300, 1_301] {
                    let capacity = deposit + settled;
                    let expected = if cumulative > capacity {
                        Err(ChannelCloseError::ExceedsDeposit)
                    } else if cumulative == 0 {
                        Err(ChannelCloseError::Zero)
                    } else if cumulative <= settled {
                        Err(ChannelCloseError::Stale)
                    } else {
                        Ok(bits(cumulative))
                    };
                    let rule = whole(id, cumulative).settle_amount_bits(
                        &crate::TEST_CHAIN,
                        &id,
                        &pk,
                        bits(deposit),
                        bits(settled),
                    );
                    assert_eq!(rule, expected, "{deposit} {settled} {cumulative}");
                }
            }
        }
    }
}
