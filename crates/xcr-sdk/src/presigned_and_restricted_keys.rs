// SPDX-License-Identifier: Apache-2.0

//! **Pre-signed transfers, restricted keys and pay buttons.**
//!
//! 1. **`PresignedTransfer` (`xcrpresigned1_`):** signed offline (for example by QR on an
//!    air-gapped machine) on its own payment lane `(sender, lane_id, lane_seq)`, so it stays valid
//!    for days or weeks while the Pocket keeps spending on other lanes.
//! 2. **`RestrictedKey`:** a hot key limited by consensus to `KEY_ROLE_POLL_ONLY (1)` or
//!    `KEY_ROLE_TRADE_ONLY (2)`. Consensus never lets it transfer or withdraw the owner's funds.
//! 3. **Pay buttons (`checkout::PayButton`):** JSON served at `GET /api/pay-button` that a website can
//!    show as a one-click payment button.

use xcr_crypto::{PublicKey, Signature, domain_hash};
use xcr_types::{Address, Amount, Hash32};

use crate::hex::{hex_decode_array, hex_encode_into};
use crate::lanes_and_bundles::parallel_lane_pay_digest;

pub const KEY_ROLE_REVOKE: u8 = 0;
pub const KEY_ROLE_POLL_ONLY: u8 = 1;
pub const KEY_ROLE_TRADE_ONLY: u8 = 2;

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

    pub fn signing_digest(&self) -> Hash32 {
        parallel_lane_pay_digest(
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
        master_seed: &[u8; 32],
    ) -> Result<(PublicKey, Vec<u8>), &'static str> {
        let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
        if kp.address() != self.sender {
            return Err("offline wallet seed does not match PresignedTransfer sender");
        }
        let sig65 =
            crate::wallet_keys::sign_self_contained(&mut kp, self.signing_digest().as_bytes());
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
    pub fn parse(code: &str) -> Option<Self> {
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
            &transfer.signing_digest(),
            &sig,
        );
        ok.then_some(Self {
            transfer,
            pubkey,
            sig,
        })
    }
}

pub fn restricted_key_bind_digest(
    owner: &Address,
    proxy_pubkey: &PublicKey,
    role: u8,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.RESTRICTED_KEY.BIND.V1",
        &[
            owner.as_bytes(),
            &[proxy_pubkey.scheme as u8],
            proxy_pubkey.merkle_root.as_bytes(),
            &[role],
            salt,
        ],
    )
}

pub fn restricted_key_signing_digest(tx_id: &Hash32, fee: Amount) -> Hash32 {
    domain_hash(
        "XCR.RESTRICTED_KEY.FEE_SIGN.V2",
        &[tx_id.as_bytes(), &fee.bits().to_le_bytes()],
    )
}

pub fn sign_restricted_key_bind_with_fee(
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
    let tx_id = restricted_key_bind_digest(&owner, proxy_pubkey, role, &salt);
    let sign_msg = restricted_key_signing_digest(&tx_id, fee);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    Ok((owner, kp.public_key(), tx_id, sig65))
}

pub fn sign_restricted_key_bind(
    owner_seed: &[u8; 32],
    proxy_pubkey: &PublicKey,
    role: u8,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    sign_restricted_key_bind_with_fee(
        owner_seed,
        proxy_pubkey,
        role,
        Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS),
        salt,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn restricted_key_use_digest(
    owner: &Address,
    role: u8,
    target_id: &Hash32,
    vote_choice_or_side: u8,
    units: u64,
    price_bits: u64,
    salt: &[u8; 16],
) -> Hash32 {
    domain_hash(
        "XCR.RESTRICTED_KEY.USE.V1",
        &[
            owner.as_bytes(),
            &[role],
            target_id.as_bytes(),
            &[vote_choice_or_side],
            &units.to_le_bytes(),
            &price_bits.to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_restricted_key_use_with_fee(
    proxy_seed: &[u8; 32],
    owner: &Address,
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
        owner,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
        &salt,
    );
    let sign_msg = restricted_key_signing_digest(&tx_id, fee);
    let sig65 = crate::wallet_keys::sign_self_contained(&mut kp, sign_msg.as_bytes());
    (kp.public_key(), tx_id, sig65)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_restricted_key_use(
    proxy_seed: &[u8; 32],
    owner: &Address,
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
        proxy_seed,
        owner,
        role,
        target_id,
        vote_choice_or_side,
        units,
        price_bits,
        default_fee,
        salt,
    )
}

pub fn verify_restricted_key_sig(pubkey: &PublicKey, digest: &Hash32, sig65: &[u8]) -> bool {
    Signature::from_bytes(sig65).is_some_and(|s| pubkey.verify(digest.as_bytes(), &s))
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
        let (pk, sig) = parsed.sign_offline(&[0x19; 32]).unwrap();
        assert!(verify_restricted_key_sig(
            &pk,
            &parsed.signing_digest(),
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
        let (pk, sig) = req.sign_offline(&seed).unwrap();
        let code = req.signed_code(&pk, &sig);
        let back = SignedPresignedTransfer::parse(&code).unwrap();
        assert_eq!(back.transfer, req);
        // The CLI prints `<pubkey66>:<signature>` on its own; pasted after the transfer it works.
        let (_, cli_part) = code.split_once(':').unwrap();
        let pasted = format!("{}\n{cli_part}", req.to_uri());
        assert_eq!(SignedPresignedTransfer::parse(&pasted), Some(back));
        // A changed amount no longer matches the signature.
        let other = PresignedTransfer {
            amount: Amount::from_credits(70).unwrap(),
            ..req
        };
        assert!(
            SignedPresignedTransfer::parse(&format!("{}:{cli_part}", other.to_uri())).is_none()
        );
    }
}
