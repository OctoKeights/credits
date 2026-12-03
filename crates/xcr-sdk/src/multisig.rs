// SPDX-License-Identifier: Apache-2.0

//! **k-of-n multisig wallets** over the air-gapped cold-transfer flow (`docs/QUANTUM_READINESS.md`
//! item 10). Replaces FROST, which split one Schnorr key and was not quantum-safe.
//!
//! 1. The members exchange their hybrid pocket public keys and build a [`MultisigPolicy`]
//!    (`xcrmsig1_`). Its account key and address follow from the policy alone.
//! 2. The online watch-only wallet prepares an `xcrunsigned1_` transfer from that address.
//! 3. Each member signs it on their own device with [`multisig_sign_cold_transfer`], producing a
//!    share (`xcrshare1_`), a full hybrid signature of about 5.4 KB.
//! 4. Anyone holding `k` shares runs [`multisig_combine_cold_transfer`] to get the
//!    `xcrsigned1_` reply, which the watch-only wallet attaches as usual.
//!
//! No member ever holds the others' secrets, and there is no dealer.

use xcr_crypto::{MultisigPolicy, Signature};
use xcr_types::Hash32;

use crate::cold_sign::{SignedColdTransfer, UnsignedColdTransfer};
use crate::hex::{hex_decode, hex_encode};

/// Prefix of a shared multisig policy.
pub const POLICY_PREFIX: &str = "xcrmsig1_";

/// `xcrmsig1_<hex policy bytes>`.
pub fn policy_to_uri(policy: &MultisigPolicy) -> String {
    format!("{POLICY_PREFIX}{}", hex_encode(&policy.to_bytes()))
}

/// Parses an `xcrmsig1_` policy (canonical encoding only).
pub fn policy_from_uri(uri: &str) -> Option<MultisigPolicy> {
    let raw = hex_decode(uri.trim().strip_prefix(POLICY_PREFIX)?)?;
    let (policy, used) = MultisigPolicy::from_bytes_prefix(&raw)?;
    (used == raw.len()).then_some(policy)
}

/// One member's signature over one cold transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultisigShare {
    pub tx_id: Hash32,
    pub member_index: u8,
    pub signature: Signature,
}

impl MultisigShare {
    pub const PREFIX: &'static str = "xcrshare1_";

    /// `xcrshare1_<hex: tx_id (32) ‖ member index (1) ‖ hybrid signature>`.
    pub fn to_uri(&self) -> String {
        let sig = self.signature.to_bytes();
        let mut raw = Vec::with_capacity(33 + sig.len());
        raw.extend_from_slice(self.tx_id.as_bytes());
        raw.push(self.member_index);
        raw.extend_from_slice(&sig);
        format!("{}{}", Self::PREFIX, hex_encode(&raw))
    }

    pub fn from_uri(uri: &str) -> Option<Self> {
        let raw = hex_decode(uri.trim().strip_prefix(Self::PREFIX)?)?;
        if raw.len() <= 33 || raw.len() > 33 + xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return None;
        }
        let signature = Signature::from_bytes(&raw[33..])?;
        matches!(signature, Signature::Hybrid { .. }).then_some(Self {
            tx_id: Hash32::from_bytes(raw[..32].try_into().ok()?),
            member_index: raw[32],
            signature,
        })
    }
}

/// Signs `unsigned` as one member of `policy`, using that member's wallet master seed.
pub fn multisig_sign_cold_transfer(
    policy: &MultisigPolicy,
    member_master_seed: &[u8; 32],
    unsigned: &UnsignedColdTransfer,
) -> Result<MultisigShare, &'static str> {
    if unsigned.from != policy.account_public_key().to_address() {
        return Err("the transfer is not from this multisig account");
    }
    let mut kp = crate::wallet_keys::pocket_keypair(member_master_seed);
    let tx_id = unsigned.signing_digest();
    let (member_index, signature) = policy
        .sign_share(&mut kp, tx_id.as_bytes())
        .ok_or("this wallet is not a member of the multisig policy")?;
    Ok(MultisigShare {
        tx_id,
        member_index,
        signature,
    })
}

/// Combines at least `threshold` members' shares into the `xcrsigned1_` reply for `unsigned`.
/// Shares for other transfers, from non-members, invalid or duplicated, are ignored.
pub fn multisig_combine_cold_transfer(
    policy: &MultisigPolicy,
    unsigned: &UnsignedColdTransfer,
    shares: &[MultisigShare],
) -> Result<SignedColdTransfer, &'static str> {
    if unsigned.from != policy.account_public_key().to_address() {
        return Err("the transfer is not from this multisig account");
    }
    let tx_id = unsigned.signing_digest();
    let usable: Vec<(u8, Signature)> = shares
        .iter()
        .filter(|s| s.tx_id == tx_id)
        .map(|s| (s.member_index, s.signature.clone()))
        .collect();
    let combined = policy
        .combine(&usable, tx_id.as_bytes())
        .ok_or("not enough valid member signatures for the threshold")?;
    Ok(SignedColdTransfer {
        tx_id,
        signature_65: combined.to_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_keys::pocket_keypair;
    use xcr_types::{Address, Amount};

    fn unsigned_from(from: Address) -> UnsignedColdTransfer {
        UnsignedColdTransfer {
            from,
            to_stealth: Address::from_bytes([0x55; 32]),
            stealth_view_tag: 0x2A,
            amount: Amount::from_chips(1_250).unwrap(),
            fee: Amount::from_bits(500),
            nonce: 1,
            value_commitment: [0x33; 32],
        }
    }

    #[test]
    fn two_of_three_cold_transfer_round_trips_through_uris() {
        let seeds = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];
        let members = seeds
            .iter()
            .map(|s| pocket_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, members).unwrap();
        let policy = policy_from_uri(&policy_to_uri(&policy)).unwrap();
        let account = policy.account_public_key();
        let unsigned = unsigned_from(account.to_address());

        let share_a = multisig_sign_cold_transfer(&policy, &seeds[0], &unsigned).unwrap();
        let share_c = multisig_sign_cold_transfer(&policy, &seeds[2], &unsigned).unwrap();
        let share_a = MultisigShare::from_uri(&share_a.to_uri()).unwrap();
        let share_c = MultisigShare::from_uri(&share_c.to_uri()).unwrap();

        // One share is not enough.
        assert!(
            multisig_combine_cold_transfer(&policy, &unsigned, std::slice::from_ref(&share_a))
                .is_err()
        );
        // The same member twice is not enough either.
        assert!(
            multisig_combine_cold_transfer(&policy, &unsigned, &[share_a.clone(), share_a.clone()])
                .is_err()
        );

        let signed =
            multisig_combine_cold_transfer(&policy, &unsigned, &[share_c, share_a]).unwrap();
        let signed = SignedColdTransfer::from_uri(&signed.to_uri()).unwrap();
        let tx = unsigned
            .attach_verified_signature(&signed, &account)
            .expect("the combined signature verifies against the multisig account");
        assert_eq!(tx.id, unsigned.signing_digest());
    }

    #[test]
    fn outsiders_and_other_transfers_are_refused() {
        let seeds = [[0xB1; 32], [0xB2; 32]];
        let members = seeds
            .iter()
            .map(|s| pocket_keypair(s).public_key())
            .collect();
        let policy = MultisigPolicy::new(2, members).unwrap();
        let unsigned = unsigned_from(policy.account_public_key().to_address());

        assert!(multisig_sign_cold_transfer(&policy, &[0xB9; 32], &unsigned).is_err());
        assert!(
            multisig_sign_cold_transfer(
                &policy,
                &seeds[0],
                &unsigned_from(Address::from_bytes([1; 32]))
            )
            .is_err()
        );

        // A share signed for a different transfer does not count.
        let mut other = unsigned.clone();
        other.nonce = 2;
        let a = multisig_sign_cold_transfer(&policy, &seeds[0], &unsigned).unwrap();
        let b_other = multisig_sign_cold_transfer(&policy, &seeds[1], &other).unwrap();
        assert!(multisig_combine_cold_transfer(&policy, &unsigned, &[a, b_other]).is_err());
    }
}
