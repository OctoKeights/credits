// SPDX-License-Identifier: Apache-2.0

//! Wire format for **On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian Cancel)**,
//! **Protocol-Native Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)**,
//! **Checkpointed Bitcoin Header-Chain Genesis Proof**, and **Stateless Anti-Amplification
//! Retry Cookies** (`NodeRpcRequest` tags `175`, `180..=190`; `NodeRpcResponse` tags `105`, `110..=112`).

use xcr_codec::struct_codec;
use xcr_contracts::wire::{
    Addr, Amt, Bytes, Codec, Epoch, Flag01, Hash, List8, Opt, Pubkey, Raw, Sampler, Sig, U8, U16,
    U64,
};
use xcr_crypto::PublicKey;
use xcr_types::{
    Address, Amount, EpochId, Hash32, LEGACY_KEM_CT_BYTES, LegacyAllocation, LegacySplitPolicy,
    MAX_LEGACY_RECIPIENTS,
};

use crate::rpc::fields::AtMost;

/// Maximum WOTS+ or hybrid multisig signature bytes accepted on Vault/Legacy actions.
pub const MAX_VAULT_OR_LEGACY_SIG_BYTES: usize = xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES;
/// Maximum pending withdrawals returned in a `VaultInfo` snapshot.
pub const MAX_VAULT_PENDING_WIRE: usize = 64;
/// Maximum finalized legacy entries returned per `FinalizedLegacyPage`.
pub const MAX_FINALIZED_LEGACY_PAGE: usize = 16;

/// Deposits `amount` from `owner`'s `Pocket` into their on-chain 24-hour `Savings Vault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultDepositWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub amount: Amount,
    pub timelock_ms: u64,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Queues a time-locked withdrawal of `amount` to `destination` from `owner`'s on-chain `VaultState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultQueueWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub destination: Address,
    pub amount: Amount,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Immediately cancels queued withdrawal `withdrawal_id` on `owner`'s `VaultState`, signed by
/// either `owner`'s hybrid account key OR `owner`'s registered WOTS+ `GuardianKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultCancelWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub withdrawal_id: u64,
    pub actor_pubkey: PublicKey,
    pub is_guardian_wots: bool,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Snapshot of an account's on-chain `VaultState` (`(id, destination, amount, unlock_at_ms)`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultInfoWire {
    pub owner: Address,
    pub balance: Amount,
    pub timelock_ms: u64,
    pub now_ms: u64,
    pub has_active_guardian: bool,
    pub pending: Vec<(u64, Address, Amount, u64)>,
}

/// Sets, updates, or clears (`clear = true`) an account's stealth-blinded `LegacySplitPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacySetPolicyWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub clear: bool,
    pub policy: Option<LegacySplitPolicy>,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Zero-fee signed check-in resetting `last_active_epoch` for `owner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatPingWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub epoch: EpochId,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Live owner (or WOTS+ Guardian) veto aborting a pending legacy claim during `grace_epochs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyCancelClaimWire {
    pub tx_id: Hash32,
    pub owner: Address,
    pub actor_pubkey: PublicKey,
    pub is_guardian_wots: bool,
    pub epoch: EpochId,
    pub salt: [u8; 16],
    pub sig: Vec<u8>,
}

/// Metadata-only status for `owner` checking their own Heartbeat Legacy Split plan (never exposes
/// recipient ciphertexts or percentages over RPC while the owner is alive).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyOwnerStatusWire {
    pub owner: Address,
    pub has_policy: bool,
    pub recipient_count: u8,
    pub inactivity_epochs: u64,
    pub grace_epochs: u64,
    pub last_active_epoch: u64,
    pub claim_started_epoch: Option<u64>,
    pub finalized_epoch: Option<u64>,
    pub active_epoch: u64,
}

/// One **finalized** legacy distribution entry (`finalized_epoch.is_some()` strictly!), allowing
/// recipients (family, friends, charities, foundations) to scan their stealth envelopes and
/// decrypt their fixed-size `512`-byte personal notes *only* after distribution has completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedLegacyEntryWire {
    pub deceased_owner: Address,
    pub finalized_epoch: u64,
    pub pool_owner_commitment: Hash32,
    pub allocations: Vec<LegacyAllocation>,
}

/// A signature on a vault action: the owner's, a guardian's WOTS+ signature or a multisig.
const VAULT_SIG: Bytes = Bytes(MAX_VAULT_OR_LEGACY_SIG_BYTES);

struct_codec! {
    pub(crate) Deposit for VaultDepositWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, amount: Amt, timelock_ms: U64, fee: Amt,
        salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    pub(crate) QueueWithdrawal for VaultQueueWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, destination: Addr, amount: Amt, fee: Amt,
        salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    pub(crate) EmergencyCancel for VaultCancelWire {
        tx_id: Hash, owner: Addr, withdrawal_id: U64, actor_pubkey: Pubkey,
        is_guardian_wots: Flag01, salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    /// A vault with its queued withdrawals, at most [`MAX_VAULT_PENDING_WIRE`].
    pub(crate) Vault for VaultInfoWire {
        owner: Addr, balance: Amt, timelock_ms: U64, now_ms: U64, has_active_guardian: Flag01,
        pending: List8(0..=MAX_VAULT_PENDING_WIRE, (U64, Addr, Amt, U64)),
    }
}

/// A recipient's share in basis points: 1 to 10,000.
struct ShareBps;
impl Codec<u16> for ShareBps {
    fn put(&self, value: &u16, out: &mut Vec<u8>) {
        U16.put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<u16> {
        U16.take(bytes, pos)
            .filter(|bps| (1..=10_000).contains(bps))
    }
    fn len(&self, _: &u16) -> usize {
        2
    }
    fn sample(&self, s: &mut Sampler) -> u16 {
        1 + (s.next() % 10_000) as u16
    }
}

/// A recipient's ML-KEM ciphertext with a `u32` length: absent (empty) for a direct
/// recipient, otherwise exactly [`LEGACY_KEM_CT_BYTES`].
struct OptionalKem;
impl Codec<Vec<u8>> for OptionalKem {
    fn put(&self, value: &Vec<u8>, out: &mut Vec<u8>) {
        Bytes(LEGACY_KEM_CT_BYTES).put(value, out);
    }
    fn take(&self, bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
        Bytes(LEGACY_KEM_CT_BYTES)
            .take(bytes, pos)
            .filter(|ct| ct.is_empty() || ct.len() == LEGACY_KEM_CT_BYTES)
    }
    fn len(&self, value: &Vec<u8>) -> usize {
        4 + value.len()
    }
    fn sample(&self, s: &mut Sampler) -> Vec<u8> {
        let len = s.length(0, LEGACY_KEM_CT_BYTES);
        s.bytes(if len == 0 { 0 } else { LEGACY_KEM_CT_BYTES })
    }
}

struct_codec! {
    /// One recipient of a legacy split.
    pub(crate) Allocation for LegacyAllocation {
        destination: Addr, share_bps: ShareBps, ephemeral_pub: Raw, view_tag: U8,
        kem_ciphertext: OptionalKem, sealed_note: Raw,
    }
}

/// The recipients of one split: 1 to [`MAX_LEGACY_RECIPIENTS`].
const ALLOCATIONS: List8<Allocation> = List8(1..=MAX_LEGACY_RECIPIENTS, Allocation);

struct_codec! {
    /// A legacy split plan.
    pub(crate) Policy for LegacySplitPolicy {
        owner: Addr, inactivity_epochs: U64, grace_epochs: U64, deeds_recipient_index: U8,
        pool_owner_commitment: Hash, allocations: ALLOCATIONS,
    }
}

/// A request either clears the plan or carries a new one, never both and never neither.
fn clears_or_sets(request: &LegacySetPolicyWire) -> bool {
    request.clear != request.policy.is_some()
}

struct_codec! {
    pub(crate) SetPolicy for LegacySetPolicyWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, clear: Flag01, policy: Opt(Policy),
        fee: Amt, salt: Raw, sig: Sig,
    } accept clears_or_sets
}

struct_codec! {
    pub(crate) Heartbeat for HeartbeatPingWire {
        tx_id: Hash, owner: Addr, owner_pubkey: Pubkey, epoch: Epoch, salt: Raw, sig: Sig,
    }
}

struct_codec! {
    pub(crate) CancelClaim for LegacyCancelClaimWire {
        tx_id: Hash, owner: Addr, actor_pubkey: Pubkey, is_guardian_wots: Flag01, epoch: Epoch,
        salt: Raw, sig: VAULT_SIG,
    }
}

struct_codec! {
    /// An owner's view of their own plan. `recipient_count` is at most
    /// [`MAX_LEGACY_RECIPIENTS`].
    pub(crate) OwnerStatus for LegacyOwnerStatusWire {
        owner: Addr, has_policy: Flag01, recipient_count: AtMost(MAX_LEGACY_RECIPIENTS as u8),
        inactivity_epochs: U64, grace_epochs: U64, last_active_epoch: U64,
        claim_started_epoch: Opt(U64), finalized_epoch: Opt(U64), active_epoch: U64,
    }
}

struct_codec! {
    /// One finalized distribution.
    pub(crate) FinalizedEntry for FinalizedLegacyEntryWire {
        deceased_owner: Addr, finalized_epoch: U64, pool_owner_commitment: Hash,
        allocations: ALLOCATIONS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{NodeRpcRequest, NodeRpcResponse};
    use xcr_crypto::SignatureScheme;
    use xcr_types::LEGACY_NOTE_SEALED_BYTES;

    #[test]
    fn vault_legacy_cookie_and_genesis_header_rpcs_roundtrip_exact() {
        let kp =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x15; 32]);
        let pk = kp.public_key();
        let owner = kp.address();
        let alloc1 = LegacyAllocation {
            destination: Address::from_bytes([0x21; 32]),
            share_bps: 6_000,
            ephemeral_pub: [0x31; 32],
            view_tag: 7,
            kem_ciphertext: vec![0x42; LEGACY_KEM_CT_BYTES],
            sealed_note: [0x55; LEGACY_NOTE_SEALED_BYTES],
        };
        let alloc2 = LegacyAllocation {
            destination: Address::from_bytes([0x22; 32]),
            share_bps: 4_000,
            ephemeral_pub: [0; 32],
            view_tag: 0,
            kem_ciphertext: Vec::new(),
            sealed_note: [0; LEGACY_NOTE_SEALED_BYTES],
        };
        let policy = LegacySplitPolicy {
            owner,
            allocations: vec![alloc1.clone(), alloc2.clone()],
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            deeds_recipient_index: 0,
            pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
        };

        let requests = vec![
            NodeRpcRequest::WithCookie {
                cookie: [1, 2, 3, 4, 5, 6, 7, 8],
                inner: Box::new(NodeRpcRequest::GetPqPoolNotes { start_index: 0 }),
            },
            NodeRpcRequest::VaultDeposit(VaultDepositWire {
                tx_id: Hash32([1; 32]),
                owner,
                owner_pubkey: pk,
                amount: Amount::from_credits(100).unwrap(),
                timelock_ms: 86_400_000,
                fee: Amount::from_bits(10),
                salt: [2; 16],
                sig: vec![3; 65],
            }),
            NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
                tx_id: Hash32([4; 32]),
                owner,
                owner_pubkey: pk,
                destination: Address::from_bytes([5; 32]),
                amount: Amount::from_credits(25).unwrap(),
                fee: Amount::from_bits(10),
                salt: [6; 16],
                sig: vec![7; 65],
            }),
            NodeRpcRequest::VaultEmergencyCancel(VaultCancelWire {
                tx_id: Hash32([8; 32]),
                owner,
                withdrawal_id: 1,
                actor_pubkey: pk,
                is_guardian_wots: true,
                salt: [9; 16],
                sig: vec![10; 2469],
            }),
            NodeRpcRequest::GetVaultState { owner },
            NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
                tx_id: Hash32([11; 32]),
                owner,
                owner_pubkey: pk,
                clear: false,
                policy: Some(policy),
                fee: Amount::from_bits(10),
                salt: [12; 16],
                sig: vec![13; 65],
            }),
            NodeRpcRequest::HeartbeatPing(HeartbeatPingWire {
                tx_id: Hash32([14; 32]),
                owner,
                owner_pubkey: pk,
                epoch: EpochId(99),
                salt: [15; 16],
                sig: vec![16; 65],
            }),
            NodeRpcRequest::BeginLegacyClaim {
                target_owner: owner,
            },
            NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
                tx_id: Hash32([17; 32]),
                owner,
                actor_pubkey: pk,
                is_guardian_wots: false,
                epoch: EpochId(100),
                salt: [18; 16],
                sig: vec![19; 65],
            }),
            NodeRpcRequest::FinalizeLegacyDistribution {
                target_owner: owner,
            },
            NodeRpcRequest::GetLegacyStatus {
                owner: Some(owner),
                finalized_start_index: 0,
            },
            NodeRpcRequest::GetLegacyStatus {
                owner: None,
                finalized_start_index: 5,
            },
            NodeRpcRequest::UnlockGenesisWithHeaders {
                headers: (0..9u8).map(|i| [0xa0 | i; 80]).collect(),
            },
        ];

        for req in requests {
            let raw = req.encode();
            assert_eq!(NodeRpcRequest::decode(&raw), Some(req));
        }

        let responses = vec![
            NodeRpcResponse::RetryWithCookie {
                cookie: [9, 8, 7, 6, 5, 4, 3, 2],
            },
            NodeRpcResponse::ContractPending {
                op_id: Hash32([7u8; 32]),
                retry_after_ms: 250,
            },
            NodeRpcResponse::VaultInfo(VaultInfoWire {
                owner,
                balance: Amount::from_credits(75).unwrap(),
                timelock_ms: 86_400_000,
                now_ms: 1_799_000_000_000,
                has_active_guardian: true,
                pending: vec![(
                    1,
                    Address::from_bytes([5; 32]),
                    Amount::from_credits(25).unwrap(),
                    1_799_086_400_000,
                )],
            }),
            NodeRpcResponse::LegacyOwnerStatus(LegacyOwnerStatusWire {
                owner,
                has_policy: true,
                recipient_count: 2,
                inactivity_epochs: 525_600,
                grace_epochs: 43_200,
                last_active_epoch: 10,
                claim_started_epoch: Some(525_615),
                finalized_epoch: None,
                active_epoch: 525_700,
            }),
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized: 1,
                start_index: 0,
                entries: vec![FinalizedLegacyEntryWire {
                    deceased_owner: owner,
                    finalized_epoch: 568_820,
                    pool_owner_commitment: Hash32::from_bytes([0x77; 32]),
                    allocations: vec![alloc1, alloc2],
                }],
            },
        ];

        for resp in responses {
            let raw = resp.encode();
            assert_eq!(NodeRpcResponse::decode(&raw), Some(resp));
        }
    }

    #[test]
    fn unlock_genesis_with_headers_is_bounded_and_refuses_the_old_header_pair() {
        use xcr_consensus::{MAX_GENESIS_CHAIN_HEADERS, MIN_GENESIS_CHAIN_HEADERS};
        let request = |n: usize| NodeRpcRequest::UnlockGenesisWithHeaders {
            headers: (0..n).map(|i| [i as u8; 80]).collect(),
        };
        for n in [MIN_GENESIS_CHAIN_HEADERS, MAX_GENESIS_CHAIN_HEADERS] {
            let raw = request(n).encode();
            assert_eq!(raw.len(), 1 + 2 + n * 80);
            assert_eq!(NodeRpcRequest::decode(&raw), Some(request(n)));
            // The loopback admin wrapper every caller uses carries the largest proof.
            let wrapped = NodeRpcRequest::WithAdminToken {
                token: [7; 32],
                inner: Box::new(request(n)),
            };
            assert_eq!(NodeRpcRequest::decode(&wrapped.encode()), Some(wrapped));
        }

        let mut raw = Vec::new();
        for n in [
            0,
            2,
            MIN_GENESIS_CHAIN_HEADERS - 1,
            MAX_GENESIS_CHAIN_HEADERS + 1,
        ] {
            raw.clear();
            request(n).encode_into(&mut raw);
            assert!(NodeRpcRequest::decode(&raw).is_none(), "{n} headers");
        }
        let good = request(8).encode();
        assert!(NodeRpcRequest::decode(&good[..good.len() - 80]).is_none());
        let mut trailing = good.clone();
        trailing.extend_from_slice(&[0u8; 80]);
        assert!(NodeRpcRequest::decode(&trailing).is_none());

        // The retired request: tag 190 followed by exactly two headers and no count.
        let mut legacy = vec![190u8];
        legacy.extend_from_slice(&[0xaa; 80]);
        legacy.extend_from_slice(&[0xbb; 80]);
        assert_eq!(legacy.len(), 161);
        assert!(NodeRpcRequest::decode(&legacy).is_none());
    }
}
