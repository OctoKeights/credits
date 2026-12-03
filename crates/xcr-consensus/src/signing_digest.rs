// SPDX-License-Identifier: Apache-2.0

//! What a transaction's signature covers: the digest of its kind, alone and bound to a chain.

use super::*;

/// Computes the canonical signing digest for a Layer-1 `TransactionKind`.
pub fn tx_signing_digest(kind: &TransactionKind) -> Hash32 {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            let null_bytes = innocence_nullifier.unwrap_or(Hash32::ZERO);
            let has_poi = [innocence_nullifier.is_some() as u8];
            domain_hash(
                "XCR.TX.FAST_TRANSFER.V1",
                &[
                    from.as_bytes(),
                    to_stealth.as_bytes(),
                    &[*stealth_view_tag],
                    &amount.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                    &nonce.to_le_bytes(),
                    commitment.as_bytes(),
                    &has_poi,
                    null_bytes.as_bytes(),
                ],
            )
        }
        TransactionKind::VaultQueueWithdrawal {
            vault_owner,
            destination,
            amount,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_QUEUE.V1",
            &[
                vault_owner.as_bytes(),
                destination.as_bytes(),
                &amount.bits().to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
        TransactionKind::VaultEmergencyCancel {
            vault_owner,
            withdrawal_id,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_CANCEL.V1",
            &[
                vault_owner.as_bytes(),
                &withdrawal_id.to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
    }
}

/// Computes a chain-separated signing digest for a Layer-1 `TransactionKind`, binding `chain_id`
/// so signatures from `LocalDevnet` or `TestnetBeta` cannot replay across networks.
pub fn tx_signing_digest_for_chain(chain_id: &str, kind: &TransactionKind) -> Hash32 {
    match kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            stealth_view_tag,
            amount,
            fee,
            nonce,
            commitment,
            innocence_nullifier,
        } => {
            let null_bytes = innocence_nullifier.unwrap_or(Hash32::ZERO);
            let has_poi = [innocence_nullifier.is_some() as u8];
            domain_hash(
                "XCR.TX.FAST_TRANSFER.V2",
                &[
                    chain_id.as_bytes(),
                    from.as_bytes(),
                    to_stealth.as_bytes(),
                    &[*stealth_view_tag],
                    &amount.bits().to_le_bytes(),
                    &fee.bits().to_le_bytes(),
                    &nonce.to_le_bytes(),
                    commitment.as_bytes(),
                    &has_poi,
                    null_bytes.as_bytes(),
                ],
            )
        }
        TransactionKind::VaultQueueWithdrawal {
            vault_owner,
            destination,
            amount,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_QUEUE.V2",
            &[
                chain_id.as_bytes(),
                vault_owner.as_bytes(),
                destination.as_bytes(),
                &amount.bits().to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
        TransactionKind::VaultEmergencyCancel {
            vault_owner,
            withdrawal_id,
            fee,
            nonce,
        } => domain_hash(
            "XCR.TX.VAULT_CANCEL.V2",
            &[
                chain_id.as_bytes(),
                vault_owner.as_bytes(),
                &withdrawal_id.to_le_bytes(),
                &fee.bits().to_le_bytes(),
                &nonce.to_le_bytes(),
            ],
        ),
    }
}
