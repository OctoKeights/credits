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

//! Wire format for **On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian Cancel)**,
//! **Protocol-Native Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)**,
//! **Checkpointed Bitcoin Header-Chain Genesis Proof**, and **Stateless Anti-Amplification
//! Retry Cookies** (`NodeRpcRequest` tags `175`, `180..=190`; `NodeRpcResponse` tags `105`, `110..=112`).
//!
//! This file holds the records these messages carry and the layout of each. The messages
//! themselves are lines of `rpc/request_table.rs` and `rpc/response_table.rs`.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{
    Addr, Amt, Bytes, Codec, Epoch, Flag01, Hash, List8, Opt, Pubkey, Raw, Sampler, Sig, U8, U16,
    U64,
};
use xcr_crypto::PublicKey;
use xcr_types::{
    Address, Amount, EpochId, Hash32, LEGACY_KEM_CT_BYTES, LEGACY_NOTE_SEALED_BYTES,
    LegacyAllocation, LegacySplitPolicy, MAX_LEGACY_RECIPIENTS,
};

use crate::rpc::fields::AtMost;

/// Maximum WOTS+ or hybrid multisig signature bytes accepted on Vault/Legacy actions.
pub const MAX_VAULT_OR_LEGACY_SIG_BYTES: usize = xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES;
/// Maximum pending withdrawals returned in a `VaultInfo` snapshot.
pub const MAX_VAULT_PENDING_WIRE: usize = 64;
/// Maximum finalized legacy entries returned per `FinalizedLegacyPage`.
pub const MAX_FINALIZED_LEGACY_PAGE: usize = 16;
/// Most bytes of entries in one `FinalizedLegacyPage`. An entry with quantum-safe recipients
/// is about 1.7 KB for each of them, so sixteen entries can be far larger than the 128 KiB a
/// packet carries; a page therefore ends at this many bytes as well as at
/// [`MAX_FINALIZED_LEGACY_PAGE`] entries. One entry of the largest size always fits.
pub const MAX_FINALIZED_LEGACY_PAGE_BYTES: usize = 96 * 1024;
const _: () = assert!(
    32 + 8
        + 32
        + 1
        + MAX_LEGACY_RECIPIENTS
            * (32 + 2 + 32 + 1 + 4 + LEGACY_KEM_CT_BYTES + LEGACY_NOTE_SEALED_BYTES)
        <= MAX_FINALIZED_LEGACY_PAGE_BYTES
);
const _: () = assert!(MAX_FINALIZED_LEGACY_PAGE_BYTES + 1024 <= crate::MAX_FRAGMENTED_PACKET_BYTES);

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
    /// The number the vault will give the next withdrawal it queues (`1` for a vault that has
    /// never queued one). Numbers already cancelled or paid out are gone from `pending`, so
    /// this is the only way to know it.
    pub next_withdrawal_id: u64,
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

/// An owner asking for the status of their own Legacy Split plan: `sig` is the owner's
/// signature over `xcr_contracts::legacy_and_vault::legacy_status_query_digest(network,
/// owner, epoch)`, and a node answers only for an epoch within one of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyStatusQueryWire {
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub epoch: EpochId,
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
        next_withdrawal_id: U64,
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
    pub(crate) StatusQuery for LegacyStatusQueryWire {
        owner: Addr, owner_pubkey: Pubkey, epoch: Epoch, sig: Sig,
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

impl FinalizedLegacyEntryWire {
    /// Bytes this entry takes in a `FinalizedLegacyPage`, as counted against
    /// [`MAX_FINALIZED_LEGACY_PAGE_BYTES`].
    pub fn wire_len(&self) -> usize {
        FinalizedEntry.len(self)
    }
}

#[cfg(test)]
mod tests;
