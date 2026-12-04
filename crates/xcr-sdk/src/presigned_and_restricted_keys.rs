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

//! **Pre-signed transfers, restricted keys and pay buttons.**
//!
//! 1. **`PresignedTransfer` (`xcrpresigned1_`):** signed offline (for example by QR on an
//!    air-gapped machine) on its own payment lane `(sender, lane_id, lane_seq)`, so it stays valid
//!    for days or weeks while the Pocket keeps spending on other lanes.
//!    **`PresignedTransferV2` (`xcrpresigned2_`)** also carries a time before which no node
//!    accepts it, and [`presign_subscription_schedule`] signs a run of them as a subscription.
//! 2. **`RestrictedKey`:** a hot key limited by consensus to `KEY_ROLE_POLL_ONLY (1)` or
//!    `KEY_ROLE_TRADE_ONLY (2)`. Consensus never lets it transfer or withdraw the owner's funds.
//!    An owner binds a trade-only key with a price band and daily caps
//!    ([`sign_trade_key_bind`], rules in `xcr_contracts::restricted_keys`).
//! 3. **Pay buttons (`checkout::PayButton`):** JSON served at `GET /api/pay-button` that a website can
//!    show as a one-click payment button.

use xcr_crypto::PublicKey;
use xcr_types::ChainDomain;
use xcr_types::{Address, Amount, Hash32};

use crate::hex::{hex_decode_array, hex_encode_into};
use crate::lanes_and_bundles::{
    LanePayTimeError, MAX_LANE_ADVANCE_SEQ, MAX_LANE_ID, check_lane_pay_not_before,
    parallel_lane_pay_digest, parallel_lane_pay_v2_digest, sign_parallel_lane_pay_v2,
};

pub use xcr_contracts::restricted_keys::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_REVOKE, KEY_ROLE_TRADE_ONLY, TRADE_KEY_DAY_SECS, TradeKeyBand,
    TradeKeyBandError, TradeKeyBindError, TradeKeyOrderError, TradeKeyUsage, check_trade_key_order,
    check_trade_key_order_with_caps, restricted_key_bind_digest, restricted_key_signing_digest,
    restricted_key_use_digest, sign_trade_key_bind, trade_key_bind_digest,
    verify_restricted_key_sig, verify_trade_key_bind,
};

/// Compact `84-byte` presigned offline unsigned transfer (`xcrpresigned1_<168-hex>`) immune to sequential
/// `PocketState::nonce` drift!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedTransfer {
    pub sender: Address,
    pub recipient: Address,
    pub lane_id: u32,
    pub lane_seq: u64,
    pub amount: Amount,
    pub fee: Amount,
}

impl PresignedTransfer {
    pub const PREFIX: &'static str = "xcrpresigned1_";

    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        parallel_lane_pay_digest(
            chain,
            &self.sender,
            &self.recipient,
            self.lane_id,
            self.lane_seq,
            self.amount,
            self.fee,
        )
    }

    pub fn to_uri(&self) -> String {
        let mut raw = [0u8; 84];
        raw[0..32].copy_from_slice(self.sender.as_bytes());
        raw[32..64].copy_from_slice(self.recipient.as_bytes());
        raw[64..68].copy_from_slice(&self.lane_id.to_le_bytes());
        raw[68..76].copy_from_slice(&self.lane_seq.to_le_bytes());
        // Pack amount (u64? 84 bytes -> 64+4+8 = 76; let's use 92 bytes for full u64 amount + u64 fee!)
        let mut full = [0u8; 92];
        full[0..76].copy_from_slice(&raw[0..76]);
        full[76..84].copy_from_slice(&self.amount.bits().to_le_bytes());
        full[84..92].copy_from_slice(&self.fee.bits().to_le_bytes());
        let mut s = String::with_capacity(Self::PREFIX.len() + 184);
        s.push_str(Self::PREFIX);
        hex_encode_into(&mut s, &full);
        s
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let full = hex_decode_array::<92>(hex_part)?;
        Some(Self {
            sender: Address::from_bytes(full[0..32].try_into().ok()?),
            recipient: Address::from_bytes(full[32..64].try_into().ok()?),
            lane_id: u32::from_le_bytes(full[64..68].try_into().ok()?),
            lane_seq: u64::from_le_bytes(full[68..76].try_into().ok()?),
            amount: Amount::from_bits(u64::from_le_bytes(full[76..84].try_into().ok()?)),
            fee: Amount::from_bits(u64::from_le_bytes(full[84..92].try_into().ok()?)),
        })
    }

    /// Signs offline on an air-gapped device with zero network access, returning `(pubkey_hex66, sig_hex130)`.
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<(PublicKey, Vec<u8>), &'static str> {
        let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
        if kp.address() != self.sender {
            return Err("offline wallet seed does not match PresignedTransfer sender");
        }
        let sig65 =
            crate::wallet_keys::sign_self_contained(&mut kp, self.signing_digest(chain).as_bytes());
        Ok((kp.public_key(), sig65))
    }

    /// The signed transfer as one piece of text to carry back to an online device:
    /// `xcrpresigned1_<transfer>:<pubkey66>:<signature>`. The CLI's `presigned-sign` prints the
    /// last two parts; [`SignedPresignedTransfer::parse`] accepts either form.
    pub fn signed_code(&self, pubkey: &PublicKey, sig: &[u8]) -> String {
        let mut s = self.to_uri();
        s.push(':');
        hex_encode_into(&mut s, &[pubkey.scheme as u8]);
        hex_encode_into(&mut s, pubkey.merkle_root.as_bytes());
        s.push(':');
        hex_encode_into(&mut s, sig);
        s
    }
}

/// A pre-signed transfer with its signature, ready to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPresignedTransfer {
    pub transfer: PresignedTransfer,
    pub pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl SignedPresignedTransfer {
    /// Reads `xcrpresigned1_<transfer>:<pubkey66>:<signature>` (whitespace instead of the first
    /// colon is accepted too, for a transfer and the CLI's `<pubkey66>:<signature>` pasted
    /// together). `None` if it's malformed or the signature doesn't match the sender.
    pub fn parse(chain: &ChainDomain, code: &str) -> Option<Self> {
        let t = code.trim();
        let (uri, rest) = t
            .split_once(':')
            .filter(|(u, _)| !u.contains(char::is_whitespace))
            .or_else(|| t.split_once(char::is_whitespace))?;
        let transfer = PresignedTransfer::from_uri(uri)?;
        let (pk_hex, sig_hex) = rest.trim().split_once(':')?;
        let pk = hex_decode_array::<33>(pk_hex.trim())?;
        let pubkey = PublicKey {
            scheme: xcr_crypto::SignatureScheme::from_u8(pk[0])?,
            merkle_root: Hash32::from_bytes(pk[1..].try_into().ok()?),
        };
        let sig = crate::hex::hex_decode(sig_hex.trim())?;
        if sig.is_empty() || sig.len() > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let ok = crate::lanes_and_bundles::verify_bundle_or_lane_sig(
            &pubkey,
            &transfer.sender,
            &transfer.signing_digest(chain),
            &sig,
        );
        ok.then_some(Self {
            transfer,
            pubkey,
            sig,
        })
    }
}

/// A pre-signed lane payment that no node accepts before a time the sender chose
/// (`xcrpresigned2_<200 hex>`, 100 bytes: the 92 of [`PresignedTransfer`] and `not_before_unix`).
///
/// The time is compared with the time of the seal that would run the payment
/// (`xcr_contracts::lanes_and_bundles::check_lane_pay_not_before`), never with a device's or a
/// node's own clock. `not_before_unix == 0` means "at once"; it is still signed differently
/// from a [`PresignedTransfer`], so neither can be presented as the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedTransferV2 {
    pub sender: Address,
    pub recipient: Address,
    pub lane_id: u32,
    pub lane_seq: u64,
    pub amount: Amount,
    pub fee: Amount,
    pub not_before_unix: u64,
}

impl PresignedTransferV2 {
    pub const PREFIX: &'static str = "xcrpresigned2_";
    /// Bytes of the encoded transfer.
    pub const RAW_LEN: usize = 100;

    pub fn signing_digest(&self, chain: &ChainDomain) -> Hash32 {
        parallel_lane_pay_v2_digest(
            chain,
            &self.sender,
            &self.recipient,
            self.lane_id,
            self.lane_seq,
            self.amount,
            self.fee,
            self.not_before_unix,
        )
    }

    /// Whether the payment may run in a seal dated `seal_time_unix`.
    pub fn check_not_before(&self, seal_time_unix: u64) -> Result<(), LanePayTimeError> {
        check_lane_pay_not_before(self.not_before_unix, seal_time_unix)
    }

    pub fn to_uri(&self) -> String {
        let mut raw = [0u8; Self::RAW_LEN];
        raw[0..32].copy_from_slice(self.sender.as_bytes());
        raw[32..64].copy_from_slice(self.recipient.as_bytes());
        raw[64..68].copy_from_slice(&self.lane_id.to_le_bytes());
        raw[68..76].copy_from_slice(&self.lane_seq.to_le_bytes());
        raw[76..84].copy_from_slice(&self.amount.bits().to_le_bytes());
        raw[84..92].copy_from_slice(&self.fee.bits().to_le_bytes());
        raw[92..100].copy_from_slice(&self.not_before_unix.to_le_bytes());
        let mut s = String::with_capacity(Self::PREFIX.len() + 2 * Self::RAW_LEN);
        s.push_str(Self::PREFIX);
        hex_encode_into(&mut s, &raw);
        s
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let hex_part = uri.trim().strip_prefix(Self::PREFIX)?;
        let raw = hex_decode_array::<{ Self::RAW_LEN }>(hex_part)?;
        Some(Self {
            sender: Address::from_bytes(raw[0..32].try_into().ok()?),
            recipient: Address::from_bytes(raw[32..64].try_into().ok()?),
            lane_id: u32::from_le_bytes(raw[64..68].try_into().ok()?),
            lane_seq: u64::from_le_bytes(raw[68..76].try_into().ok()?),
            amount: Amount::from_bits(u64::from_le_bytes(raw[76..84].try_into().ok()?)),
            fee: Amount::from_bits(u64::from_le_bytes(raw[84..92].try_into().ok()?)),
            not_before_unix: u64::from_le_bytes(raw[92..100].try_into().ok()?),
        })
    }

    /// Signs offline: `(pubkey, signature)`. Refuses a seed that is not the sender's, a lane
    /// outside `1..=10000`, a zero amount and the last sequence number.
    pub fn sign_offline(
        &self,
        chain: &ChainDomain,
        master_seed: &[u8; 32],
    ) -> Result<(PublicKey, Vec<u8>), &'static str> {
        let (sender, pubkey, _, sig) = sign_parallel_lane_pay_v2(
            chain,
            master_seed,
            &self.recipient,
            self.lane_id,
            self.lane_seq,
            self.amount,
            self.fee,
            self.not_before_unix,
        )?;
        if sender != self.sender {
            return Err("offline wallet seed does not match PresignedTransfer sender");
        }
        Ok((pubkey, sig))
    }

    /// The signed transfer as one piece of text: `xcrpresigned2_<transfer>:<pubkey66>:<signature>`.
    pub fn signed_code(&self, pubkey: &PublicKey, sig: &[u8]) -> String {
        let mut s = self.to_uri();
        s.push(':');
        hex_encode_into(&mut s, &[pubkey.scheme as u8]);
        hex_encode_into(&mut s, pubkey.merkle_root.as_bytes());
        s.push(':');
        hex_encode_into(&mut s, sig);
        s
    }
}

/// A [`PresignedTransferV2`] with its signature, ready to hand to whoever will send it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPresignedTransferV2 {
    pub transfer: PresignedTransferV2,
    pub pubkey: PublicKey,
    pub sig: Vec<u8>,
}

impl SignedPresignedTransferV2 {
    /// Reads `xcrpresigned2_<transfer>:<pubkey66>:<signature>`. `None` if it's malformed, is a
    /// `xcrpresigned1_` code, or the signature doesn't match the sender and every field.
    pub fn parse(chain: &ChainDomain, code: &str) -> Option<Self> {
        let (uri, rest) = code.trim().split_once(':')?;
        let transfer = PresignedTransferV2::from_uri(uri)?;
        let (pk_hex, sig_hex) = rest.trim().split_once(':')?;
        let pk = hex_decode_array::<33>(pk_hex.trim())?;
        let pubkey = PublicKey {
            scheme: xcr_crypto::SignatureScheme::from_u8(pk[0])?,
            merkle_root: Hash32::from_bytes(pk[1..].try_into().ok()?),
        };
        let sig = crate::hex::hex_decode(sig_hex.trim())?;
        if sig.is_empty() || sig.len() > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let ok = crate::lanes_and_bundles::verify_bundle_or_lane_sig(
            &pubkey,
            &transfer.sender,
            &transfer.signing_digest(chain),
            &sig,
        );
        ok.then_some(Self {
            transfer,
            pubkey,
            sig,
        })
    }

    /// The text [`Self::parse`] reads.
    pub fn code(&self) -> String {
        self.transfer.signed_code(&self.pubkey, &self.sig)
    }
}

/// The most payments one subscription schedule may hold: ten years of monthly payments. Each
/// signed payment is about 5.4 kB.
pub const MAX_SCHEDULE_PAYMENTS: u32 = 120;

/// What a subscription schedule pays, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionTerms {
    pub recipient: Address,
    /// A lane used for this subscription and nothing else, `1..=10000`.
    pub lane_id: u32,
    /// The lane's next sequence number, as the node reports it (0 for a lane never used).
    pub first_lane_seq: u64,
    /// What each payment moves.
    pub amount: Amount,
    /// The network fee each payment carries.
    pub fee: Amount,
    /// The earliest time of the first payment.
    pub first_not_before_unix: u64,
    /// Seconds from one payment's earliest time to the next's.
    pub interval_secs: u64,
    /// How many payments, `1..=MAX_SCHEDULE_PAYMENTS`.
    pub count: u32,
}

/// A signed subscription: `count` pre-signed payments on one lane, consecutive in sequence and
/// each valid `interval_secs` after the one before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionSchedule {
    pub payments: Vec<SignedPresignedTransferV2>,
}

impl SubscriptionSchedule {
    /// The sequence number that cancels every payment of the schedule not yet made, when the
    /// lane is moved forward to it (`xcr_contracts::lanes_and_bundles::sign_lane_advance`).
    pub fn cancel_seq(&self) -> Option<u64> {
        self.payments.last()?.transfer.lane_seq.checked_add(1)
    }

    /// Everything the schedule can ever take from the Pocket, fees included.
    pub fn total_with_fees(&self) -> Option<Amount> {
        self.payments.iter().try_fold(Amount::ZERO, |sum, p| {
            sum.checked_add(p.transfer.amount)?
                .checked_add(p.transfer.fee)
        })
    }

    /// The codes to hand to the recipient, first payment first.
    pub fn codes(&self) -> Vec<String> {
        self.payments
            .iter()
            .map(SignedPresignedTransferV2::code)
            .collect()
    }
}

/// Signs a subscription: `terms.count` payments of `terms.amount` to `terms.recipient` on lane
/// `terms.lane_id`, numbered `first_lane_seq, first_lane_seq + 1, ...` and valid from
/// `first_not_before_unix, first_not_before_unix + interval_secs, ...`.
///
/// The recipient sends each payment when its time has come. A lane takes its payments strictly
/// in order, so the recipient can never take a later payment before an earlier one, nor any
/// payment before its time, nor more than `count` of them. A payment the recipient did not send
/// when it fell due stays valid: it can still be sent later, followed at once by any others
/// whose time has also come.
///
/// The lane must carry nothing else: any other payment on it takes a sequence number the
/// schedule needs and leaves the rest of the schedule unusable.
pub fn presign_subscription_schedule(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    terms: &SubscriptionTerms,
) -> Result<SubscriptionSchedule, &'static str> {
    if terms.count == 0 || terms.count > MAX_SCHEDULE_PAYMENTS {
        return Err("a subscription holds 1 to 120 payments");
    }
    if terms.interval_secs == 0 {
        return Err("the time between payments must be more than 0 seconds");
    }
    if terms.amount.is_zero() {
        return Err("each payment must move more than 0 XCR");
    }
    if terms.lane_id == 0 || terms.lane_id > MAX_LANE_ID {
        return Err("lane_id must be 1..=10000");
    }
    let sender = crate::wallet_keys::pocket_keypair(master_seed).address();
    if sender == terms.recipient {
        return Err("you can't subscribe to yourself");
    }
    // Check the whole schedule fits before signing any of it.
    let steps = u64::from(terms.count - 1);
    let last_seq = terms
        .first_lane_seq
        .checked_add(steps)
        .filter(|s| *s < MAX_LANE_ADVANCE_SEQ)
        .ok_or("the lane has too few sequence numbers left")?;
    terms
        .interval_secs
        .checked_mul(steps)
        .and_then(|span| terms.first_not_before_unix.checked_add(span))
        .ok_or("the last payment's time is out of range")?;
    let per_payment = terms
        .amount
        .checked_add(terms.fee)
        .ok_or("amount and fee are out of range")?;
    per_payment
        .bits()
        .checked_mul(u64::from(terms.count))
        .ok_or("the schedule's total is out of range")?;

    let mut payments = Vec::with_capacity(terms.count as usize);
    for i in 0..u64::from(terms.count) {
        let transfer = PresignedTransferV2 {
            sender,
            recipient: terms.recipient,
            lane_id: terms.lane_id,
            lane_seq: terms.first_lane_seq + i,
            amount: terms.amount,
            fee: terms.fee,
            not_before_unix: terms.first_not_before_unix + terms.interval_secs * i,
        };
        let (pubkey, sig) = transfer.sign_offline(chain, master_seed)?;
        payments.push(SignedPresignedTransferV2 {
            transfer,
            pubkey,
            sig,
        });
    }
    debug_assert_eq!(payments.last().map(|p| p.transfer.lane_seq), Some(last_seq));
    Ok(SubscriptionSchedule { payments })
}

/// Checks a schedule someone handed over, as the recipient should before relying on it: every
/// payment is signed by one sender, pays `recipient` the same amount on one lane, the sequence
/// numbers are consecutive and no payment is valid earlier than the one before it. Returns the
/// sender.
pub fn verify_subscription_schedule(
    chain: &ChainDomain,
    codes: &[&str],
    recipient: &Address,
) -> Result<Address, &'static str> {
    let mut parsed = Vec::with_capacity(codes.len());
    for code in codes {
        parsed.push(
            SignedPresignedTransferV2::parse(chain, code)
                .ok_or("a payment's code is malformed or its signature is wrong")?,
        );
    }
    let first = parsed.first().ok_or("the schedule is empty")?.clone();
    if parsed.len() > MAX_SCHEDULE_PAYMENTS as usize {
        return Err("a subscription holds 1 to 120 payments");
    }
    let mut prev: Option<&PresignedTransferV2> = None;
    for p in &parsed {
        let t = &p.transfer;
        if t.sender != first.transfer.sender
            || p.pubkey != first.pubkey
            || t.recipient != *recipient
            || t.lane_id != first.transfer.lane_id
            || t.amount != first.transfer.amount
            || t.fee != first.transfer.fee
            || t.amount.is_zero()
        {
            return Err("the payments don't all belong to one subscription to you");
        }
        if let Some(q) = prev
            && (q.lane_seq.checked_add(1) != Some(t.lane_seq)
                || t.not_before_unix < q.not_before_unix)
        {
            return Err("the payments are not in order");
        }
        prev = Some(t);
    }
    Ok(first.transfer.sender)
}

pub fn sign_restricted_key_bind_with_fee(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    proxy_pubkey: &PublicKey,
    role: u8,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if role > KEY_ROLE_TRADE_ONLY {
        return Err("restricted key role must be 0 (Revoke), 1 (PollOnly), or 2 (TradeOnly)");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(owner_seed);
    let owner = kp.address();
    let tx_id = restricted_key_bind_digest(chain, &owner, proxy_pubkey, role, &salt);
    let sign_msg = restricted_key_signing_digest(chain, &tx_id, fee);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    Ok((owner, kp.public_key(), tx_id, sig65))
}

pub fn sign_restricted_key_bind(
    chain: &ChainDomain,
    owner_seed: &[u8; 32],
    proxy_pubkey: &PublicKey,
    role: u8,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    sign_restricted_key_bind_with_fee(
        chain,
        owner_seed,
        proxy_pubkey,
        role,
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        salt,
    )
}

/// Signs one use of a restricted key. `bind_id` is the id of the key's bind in force (from
/// the node request `GetRestrictedKey`, or the owner): a use signed under an
/// earlier bind is refused once the key is revoked or bound again.
#[allow(clippy::too_many_arguments)]
pub fn sign_restricted_key_use_with_fee(
    chain: &ChainDomain,
    proxy_seed: &[u8; 32],
    owner: &Address,
    bind_id: &Hash32,
    role: u8,
    target_id: &Hash32,
    vote_choice_or_side: u8,
    units: u64,
    price_bits: u64,
    fee: Amount,
    salt: [u8; 16],
) -> (PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::wallet_keys::pocket_keypair(proxy_seed);
    let tx_id = restricted_key_use_digest(
        chain,
        owner,
        bind_id,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
        &salt,
    );
    let sign_msg = restricted_key_signing_digest(chain, &tx_id, fee);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    (kp.public_key(), tx_id, sig65)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_restricted_key_use(
    chain: &ChainDomain,
    proxy_seed: &[u8; 32],
    owner: &Address,
    bind_id: &Hash32,
    role: u8,
    target_id: &Hash32,
    vote_choice_or_side: u8,
    units: u64,
    price_bits: u64,
    salt: [u8; 16],
) -> (PublicKey, Hash32, Vec<u8>) {
    let default_fee = if role == KEY_ROLE_POLL_ONLY {
        Amount::ZERO
    } else {
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS)
    };
    sign_restricted_key_use_with_fee(
        chain,
        proxy_seed,
        owner,
        bind_id,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
        default_fee,
        salt,
    )
}

/// Formats a pay button (`xcr-pay-button-v1`): JSON a website serves and a wallet opens, shows
/// and pays. See [`crate::checkout::PayButton`].
pub fn format_pay_button_json(target: &str, amount_xcr: &str, label: &str) -> String {
    crate::checkout::PayButton::standard(target, amount_xcr, label).to_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presigned_transfer_and_restricted_key_verify() {
        let sender = crate::wallet_keys::pocket_keypair(&[0x19; 32]).address();
        let req = PresignedTransfer {
            sender,
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 777,
            lane_seq: 0,
            amount: Amount::from_credits(12).unwrap(),
            fee: Amount::from_bits(500),
        };
        let parsed = PresignedTransfer::from_uri(&req.to_uri()).unwrap();
        assert_eq!(parsed, req);
        let (pk, sig) = parsed
            .sign_offline(&crate::TEST_CHAIN, &[0x19; 32])
            .unwrap();
        assert!(verify_restricted_key_sig(
            &pk,
            &parsed.signing_digest(&crate::TEST_CHAIN),
            &sig
        ));

        let pay_button = format_pay_button_json("@alice.xcr", "5.00", "Coffee");
        assert!(pay_button.contains(r#""schema":"xcr-pay-button-v1""#));
    }

    #[test]
    fn signed_presigned_code_round_trips_and_refuses_tampering() {
        let seed = [0x19; 32];
        let req = PresignedTransfer {
            sender: crate::wallet_keys::pocket_keypair(&seed).address(),
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 4_242,
            lane_seq: 0,
            amount: Amount::from_credits(7).unwrap(),
            fee: Amount::from_bits(500),
        };
        let (pk, sig) = req.sign_offline(&crate::TEST_CHAIN, &seed).unwrap();
        let code = req.signed_code(&pk, &sig);
        let back = SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &code).unwrap();
        assert_eq!(back.transfer, req);
        // The CLI prints `<pubkey66>:<signature>` on its own; pasted after the transfer it works.
        let (_, cli_part) = code.split_once(':').unwrap();
        let pasted = format!("{}\n{cli_part}", req.to_uri());
        assert_eq!(
            SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &pasted),
            Some(back)
        );
        // A changed amount no longer matches the signature.
        let other = PresignedTransfer {
            amount: Amount::from_credits(70).unwrap(),
            ..req
        };
        assert!(
            SignedPresignedTransfer::parse(
                &crate::TEST_CHAIN,
                &format!("{}:{cli_part}", other.to_uri())
            )
            .is_none()
        );
    }

    fn terms(seed: &[u8; 32], count: u32) -> (Address, SubscriptionTerms) {
        (
            crate::wallet_keys::pocket_keypair(seed).address(),
            SubscriptionTerms {
                recipient: Address::from_bytes([0x88; 32]),
                lane_id: 4_000,
                first_lane_seq: 0,
                amount: Amount::from_credits(9).unwrap(),
                fee: Amount::from_bits(500),
                first_not_before_unix: 1_900_000_000,
                interval_secs: 30 * 86_400,
                count,
            },
        )
    }

    #[test]
    fn presigned_v2_code_round_trips_and_is_not_a_v1_code() {
        let seed = [0x19; 32];
        let t = PresignedTransferV2 {
            sender: crate::wallet_keys::pocket_keypair(&seed).address(),
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 4_242,
            lane_seq: 3,
            amount: Amount::from_credits(7).unwrap(),
            fee: Amount::from_bits(500),
            not_before_unix: 1_900_000_000,
        };
        let uri = t.to_uri();
        assert_eq!(
            uri.len(),
            PresignedTransferV2::PREFIX.len() + 2 * PresignedTransferV2::RAW_LEN
        );
        assert_eq!(PresignedTransferV2::from_uri(&uri), Some(t.clone()));
        // Neither kind of code parses as the other.
        assert!(PresignedTransfer::from_uri(&uri).is_none());
        let v1 = PresignedTransfer {
            sender: t.sender,
            recipient: t.recipient,
            lane_id: t.lane_id,
            lane_seq: t.lane_seq,
            amount: t.amount,
            fee: t.fee,
        };
        assert!(PresignedTransferV2::from_uri(&v1.to_uri()).is_none());
        assert_ne!(
            v1.signing_digest(&crate::TEST_CHAIN),
            t.signing_digest(&crate::TEST_CHAIN)
        );
        // Truncated, extended and non-hex codes are refused.
        assert!(PresignedTransferV2::from_uri(&uri[..uri.len() - 2]).is_none());
        assert!(PresignedTransferV2::from_uri(&format!("{uri}00")).is_none());
        assert!(PresignedTransferV2::from_uri(&uri.replace('0', "g")).is_none());

        let (pk, sig) = t.sign_offline(&crate::TEST_CHAIN, &seed).unwrap();
        let code = t.signed_code(&pk, &sig);
        let back = SignedPresignedTransferV2::parse(&crate::TEST_CHAIN, &code).unwrap();
        assert_eq!(back.transfer, t);
        assert_eq!(back.code(), code);
        // The V1 parser refuses a V2 code.
        assert!(SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &code).is_none());
        let (_, tail) = code.split_once(':').unwrap();
        // A V2 signature pasted behind the same transfer written as V1 does not verify.
        assert!(
            SignedPresignedTransfer::parse(&crate::TEST_CHAIN, &format!("{}:{tail}", v1.to_uri()))
                .is_none()
        );
        // A V1 signature pasted behind the V2 transfer does not verify either.
        let (pk1, sig1) = v1.sign_offline(&crate::TEST_CHAIN, &seed).unwrap();
        let code1 = v1.signed_code(&pk1, &sig1);
        let (_, tail1) = code1.split_once(':').unwrap();
        assert!(
            SignedPresignedTransferV2::parse(&crate::TEST_CHAIN, &format!("{uri}:{tail1}"))
                .is_none()
        );
        // Changing any field breaks the signature: earlier time, no time, more money, other
        // recipient, other sequence number.
        for other in [
            PresignedTransferV2 {
                not_before_unix: 1_899_999_999,
                ..t.clone()
            },
            PresignedTransferV2 {
                not_before_unix: 0,
                ..t.clone()
            },
            PresignedTransferV2 {
                amount: Amount::from_credits(70).unwrap(),
                ..t.clone()
            },
            PresignedTransferV2 {
                recipient: Address::from_bytes([0x89; 32]),
                ..t.clone()
            },
            PresignedTransferV2 {
                lane_seq: 4,
                ..t.clone()
            },
        ] {
            assert!(
                SignedPresignedTransferV2::parse(
                    &crate::TEST_CHAIN,
                    &format!("{}:{tail}", other.to_uri())
                )
                .is_none()
            );
        }
        // A wrong seed cannot sign for this sender.
        assert!(t.sign_offline(&crate::TEST_CHAIN, &[0x1a; 32]).is_err());
        // The time is checked against the seal's time.
        assert!(t.check_not_before(1_899_999_999).is_err());
        assert!(t.check_not_before(1_900_000_000).is_ok());
    }

    #[test]
    fn subscription_schedule_is_consecutive_and_increasing() {
        let seed = [0x21; 32];
        let (sender, tm) = terms(&seed, 4);
        let s = presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &tm).unwrap();
        assert_eq!(s.payments.len(), 4);
        for (i, p) in s.payments.iter().enumerate() {
            let i = i as u64;
            assert_eq!(p.transfer.sender, sender);
            assert_eq!(p.transfer.recipient, tm.recipient);
            assert_eq!(p.transfer.lane_id, 4_000);
            assert_eq!(p.transfer.lane_seq, i);
            assert_eq!(p.transfer.not_before_unix, 1_900_000_000 + i * 30 * 86_400);
            assert_eq!(p.transfer.amount, tm.amount);
            assert!(crate::lanes_and_bundles::verify_bundle_or_lane_sig(
                &p.pubkey,
                &sender,
                &p.transfer.signing_digest(&crate::TEST_CHAIN),
                &p.sig
            ));
        }
        assert_eq!(s.cancel_seq(), Some(4));
        assert_eq!(
            s.total_with_fees(),
            Some(Amount::from_bits(4 * (9_000_000 + 500)))
        );
        let codes = s.codes();
        let refs: Vec<&str> = codes.iter().map(String::as_str).collect();
        assert_eq!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &refs, &tm.recipient),
            Ok(sender)
        );
        // Meant for someone else.
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &refs, &Address::from_bytes([1; 32]))
                .is_err()
        );
        // A payment left out, or two swapped, is noticed.
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[0], refs[2]], &tm.recipient)
                .is_err()
        );
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[1], refs[0]], &tm.recipient)
                .is_err()
        );
        assert!(verify_subscription_schedule(&crate::TEST_CHAIN, &[], &tm.recipient).is_err());
        // A payment from another schedule (other amount) is noticed.
        let mut other = tm;
        other.amount = Amount::from_credits(10).unwrap();
        other.first_lane_seq = 1;
        let o = presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &other)
            .unwrap()
            .codes();
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[0], &o[0]], &tm.recipient)
                .is_err()
        );
        // A payment signed by someone else is noticed.
        let mut theirs = tm;
        theirs.first_lane_seq = 1;
        let x = presign_subscription_schedule(&crate::TEST_CHAIN, &[0x22; 32], &theirs)
            .unwrap()
            .codes();
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[0], &x[0]], &tm.recipient)
                .is_err()
        );
        // A schedule that starts on a used lane carries on from the lane's number.
        let mut later = tm;
        later.first_lane_seq = 17;
        later.count = 2;
        let l = presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &later).unwrap();
        assert_eq!(l.payments[1].transfer.lane_seq, 18);
        assert_eq!(l.cancel_seq(), Some(19));
    }

    #[test]
    fn subscription_schedule_refuses_bad_terms_without_overflow() {
        let seed = [0x21; 32];
        let (sender, good) = terms(&seed, 2);
        let bad = |f: &dyn Fn(&mut SubscriptionTerms)| {
            let mut t = good;
            f(&mut t);
            presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &t).is_err()
        };
        assert!(bad(&|t| t.count = 0));
        assert!(bad(&|t| t.count = MAX_SCHEDULE_PAYMENTS + 1));
        assert!(bad(&|t| t.interval_secs = 0));
        assert!(bad(&|t| t.amount = Amount::ZERO));
        assert!(bad(&|t| t.lane_id = 0));
        assert!(bad(&|t| t.lane_id = 10_001));
        assert!(bad(&|t| t.recipient = sender));
        assert!(bad(&|t| t.first_lane_seq = u64::MAX));
        assert!(bad(&|t| t.first_lane_seq = MAX_LANE_ADVANCE_SEQ - 1));
        assert!(bad(&|t| t.first_not_before_unix = u64::MAX));
        assert!(bad(&|t| t.interval_secs = u64::MAX));
        assert!(bad(&|t| t.amount = Amount::from_bits(u64::MAX)));
        assert!(bad(&|t| t.amount = Amount::from_bits(u64::MAX / 2)));
        assert!(!bad(&|t| t.first_lane_seq = MAX_LANE_ADVANCE_SEQ - 2));
    }
}
