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

//! The records the ledger keeps for each kind of contract and account object.

use xcr_crypto::PublicKey;
use xcr_types::{Address, Amount, EpochId, Hash32, PocketState};

use crate::WalRecord;

/// Stored `Spending Pocket` entry pairing public verification key with live balance/nonce state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPocket {
    pub public_key: PublicKey,
    pub state: PocketState,
}

/// Materialized Layer-1 Hash-Time-Locked Conditional Escrow (`HTLC`) for cross-chain atomic swaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHtlc {
    pub escrow_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub hashlock: Hash32,
    pub expiry_unix: u64,
    /// `0 = Open`, `1 = Claimed (preimage revealed)`, `2 = Refunded (expired)`.
    pub status: u8,
    pub revealed_preimage: Option<[u8; 32]>,
}

/// Materialized Layer-1 unidirectional streaming micropayment channel (`PayChan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPayChannel {
    pub channel_id: Hash32,
    pub payer: Address,
    pub payer_pubkey: PublicKey,
    pub payee: Address,
    pub deposit: Amount,
    pub expiry_unix: u64,
    pub closed: bool,
    pub settled_amount: Amount,
}

/// Materialized `CredScript` Pay-to-Script-Hash (`P2SH`) smart vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredScriptVault {
    pub vault_id: Hash32,
    pub depositor: Address,
    pub script_hash: Hash32,
    pub amount: Amount,
    pub spent: bool,
}

/// Materialized cumulative spend & revocation tracker for a `LimitedKeyGrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredSessionState {
    pub session_id: Hash32,
    pub cumulative_spent: Amount,
    pub revoked: bool,
}

/// Materialized fixed-supply token definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredToken {
    pub asset_id: Hash32,
    pub issuer: Address,
    pub ticker: String,
    pub total_supply: u64,
    pub decimals: u8,
}

/// Materialized group pledge: all-or-nothing funding (`PledgeVault`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredGroupPledge {
    pub group_pledge_id: Hash32,
    pub creator: Address,
    pub beneficiary: Address,
    pub title: String,
    pub goal_amount: Amount,
    pub deadline_unix: u64,
    /// `0 = Open`, `1 = Funded (goal met)`, `2 = Refunded (expired below goal)`.
    pub status: u8,
    pub pledges: Vec<(Address, Amount)>,
}

/// Supply check: ledger balance sheet and conservation summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplyCheckReport {
    pub pockets_total: Amount,
    pub stealth_utxos_total: Amount,
    pub locked_contracts_total: Amount,
    /// Held by cold-archived pockets awaiting revival (`archival`).
    pub archived_pockets_total: Amount,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub delta_conservation_verified: bool,
}

/// Materialized limit order (`Ask` escrows `remaining_units` of `asset_id`;
/// `Bid` escrows `escrowed_xcr` in `XCR` bits).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOrder {
    pub order_id: Hash32,
    pub seq_priority: u64,
    pub maker: Address,
    pub asset_id: Hash32,
    pub is_sell_asset: bool,
    pub remaining_units: u64,
    pub price_bits_per_unit: u64,
    pub escrowed_xcr: Amount,
    pub closed: bool,
}

/// Materialized `@name.xcr` handle record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOnchainHandle {
    pub name: String,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub stealth_uri: String,
    /// The epoch the current owner took the handle: by registering it (including re-registering
    /// a handle that was released or freed) or by a transfer from another owner. An owner who
    /// only changes the handle's stealth address keeps it. Under the practice network's genesis
    /// rules every update set it. Apps compare it with the current epoch to warn when a handle
    /// changed owner recently (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    pub owner_since_epoch: u64,
}

/// Materialized deed: a unique, one-of-a-kind bearer item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDeed {
    pub deed_id: Hash32,
    pub issuer: Address,
    pub owner: Address,
    pub collection: String,
    pub title: String,
    pub content_hash: Hash32,
}

/// Materialized endorsement (a signed claim; only its hash is on-chain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEndorsement {
    pub endorsement_id: Hash32,
    pub endorser: Address,
    pub subject: Address,
    pub schema: String,
    pub claim_commitment: Hash32,
    pub expiry_unix: u64,
    pub revoked: bool,
}

/// Materialized advisory poll (practice network only; changes no rule).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPoll {
    pub poll_id: Hash32,
    pub proposer: Address,
    pub title: String,
    pub param_key: String,
    pub param_value: u64,
    pub deadline_unix: u64,
    /// `(voter_address, choice: 0=No, 1=Yes, 2=Abstain)`.
    pub votes: Vec<(Address, u8)>,
}

/// Materialized deposit filter: a recipient's opt-in limits on incoming deposits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDepositFilter {
    pub owner: Address,
    pub min_deposit: Amount,
    pub strict_allowlist_only: bool,
    pub allowlist: Vec<Address>,
}

/// Materialized constant-product (`x * y = k`) liquidity pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredLiquidityPool {
    pub asset_id: Hash32,
    pub reserve_xcr: Amount,
    pub reserve_asset: u64,
    pub total_lp_shares: u64,
}

/// Materialized held payment, waiting for a recipient who may not be registered yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHeldPayment {
    pub claim_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub expiry_unix: u64,
    pub closed: bool,
}

/// Materialized drop (`xcrdrop1_`): equal shares, one claim per Pocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredDrop {
    pub drop_id: Hash32,
    pub creator: Address,
    pub each_amount: Amount,
    pub remaining_claims: u16,
    /// Hash of the claim public key the link's secret derives; claims are signed by that key.
    pub claim_key_root: Hash32,
    pub expiry_unix: u64,
    pub claimants: Vec<Address>,
}

/// What the pool fast path keeps in the ledger (`docs/CONSENSUS_PONC.md` §4.3.1): the roots a
/// pool spend may prove against, and the nullifiers frozen because their owner signed two
/// competing spends. Every node holds the same, it is in the state root, and a snapshot
/// carries it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqPoolFastState {
    /// The note-tree root after each of the last seals, oldest first.
    pub anchors: Vec<Hash32>,
    /// `(nullifier key, epoch frozen in, competing transaction id)`, sorted.
    pub frozen: Vec<(Hash32, EpochId, Hash32)>,
}

impl PqPoolFastState {
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty() && self.frozen.is_empty()
    }

    /// Whether `root` is the note-tree root after one of the seals kept as anchors.
    pub fn is_anchor(&self, root: &Hash32) -> bool {
        self.anchors.contains(root)
    }

    /// Whether the nullifier with this key is frozen.
    pub fn is_frozen(&self, nullifier_key: &Hash32) -> bool {
        self.frozen.iter().any(|(nf, _, _)| nf == nullifier_key)
    }

    /// The epoch a nullifier was frozen in and the spends competing for it.
    pub fn frozen_candidates(&self, nullifier_key: &Hash32) -> Option<(EpochId, Vec<Hash32>)> {
        let rows: Vec<&(Hash32, EpochId, Hash32)> = self
            .frozen
            .iter()
            .filter(|(nf, _, _)| nf == nullifier_key)
            .collect();
        let epoch = rows.first()?.1;
        Some((epoch, rows.iter().map(|(_, _, tx)| *tx).collect()))
    }

    /// The state's leaf in the ledger's state root.
    pub fn leaf_hash(&self) -> Hash32 {
        let mut anchors = Vec::with_capacity(self.anchors.len() * 32);
        for a in &self.anchors {
            anchors.extend_from_slice(a.as_bytes());
        }
        let mut frozen = Vec::with_capacity(self.frozen.len() * 72);
        for (nf, epoch, tx) in &self.frozen {
            frozen.extend_from_slice(nf.as_bytes());
            frozen.extend_from_slice(&epoch.0.to_le_bytes());
            frozen.extend_from_slice(tx.as_bytes());
        }
        xcr_crypto::domain_hash(
            "XCR.STATE.POOL_FAST.V1",
            &[
                &(self.anchors.len() as u32).to_le_bytes(),
                &anchors,
                &(self.frozen.len() as u32).to_le_bytes(),
                &frozen,
            ],
        )
    }

    /// The record that sets this state.
    pub fn to_record(&self) -> WalRecord {
        WalRecord::SetPqPoolFastState {
            anchors: self.anchors.clone(),
            frozen: self.frozen.clone(),
        }
    }
}

/// The upgrade-signalling tally the ledger keeps (`docs/UPGRADES.md` §3, §9): the last epoch
/// counted, and one row per deployment whose window has begun. Every node holds the same, it
/// is in the state root once it is non-empty, and a snapshot carries it. Empty until the first
/// signalling window, so a network with no signalled deployment commits to the same root as before.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalTallyState {
    pub last_epoch: Option<EpochId>,
    /// `(version, yes weight, total weight, activation epoch if locked in, basis points if failed)`.
    pub rows: Vec<(u16, u128, u128, Option<u64>, Option<u64>)>,
}

impl SignalTallyState {
    pub fn is_empty(&self) -> bool {
        self.last_epoch.is_none() && self.rows.is_empty()
    }

    /// The state's leaf in the ledger's state root. Row order does not change it.
    pub fn leaf_hash(&self) -> Hash32 {
        let mut rows = self.rows.clone();
        rows.sort_by_key(|row| row.0);
        let mut body = Vec::with_capacity(rows.len() * 42);
        for (version, yes, total, locked, failed) in &rows {
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&yes.to_le_bytes());
            body.extend_from_slice(&total.to_le_bytes());
            body.extend_from_slice(&locked.unwrap_or(0).to_le_bytes());
            body.push(u8::from(locked.is_some()));
            body.extend_from_slice(&failed.unwrap_or(0).to_le_bytes());
            body.push(u8::from(failed.is_some()));
        }
        let last = self.last_epoch.map_or(0, |epoch| epoch.0);
        xcr_crypto::domain_hash(
            "XCR.STATE.SIGNAL_TALLY.V1",
            &[
                &last.to_le_bytes(),
                &[u8::from(self.last_epoch.is_some())],
                &(rows.len() as u32).to_le_bytes(),
                &body,
            ],
        )
    }

    /// The record that sets this state.
    pub fn to_record(&self) -> WalRecord {
        WalRecord::SetSignalTally {
            last_epoch: self.last_epoch,
            rows: self.rows.clone(),
        }
    }
}

#[cfg(test)]
mod signal_tally_tests {
    use super::*;
    use crate::LedgerState;

    /// An empty tally is not a leaf, so a network with no signalling window keeps its state root.
    /// A counted window is a leaf, and rebuilding the tree from the ledger finds the same root.
    #[test]
    fn a_signal_tally_changes_the_state_root_only_once_a_window_is_counted() {
        let mut ledger = LedgerState::new();
        let before = ledger.compute_state_merkle_root();
        ledger.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: None,
                rows: Vec::new(),
            },
            true,
        );
        assert_eq!(ledger.compute_state_merkle_root(), before);
        ledger.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: Some(EpochId(8)),
                rows: vec![(2, 900, 1_000, Some(12), None)],
            },
            true,
        );
        let counted = ledger.compute_state_merkle_root();
        assert_ne!(counted, before);
        ledger.recompute_state_tree();
        assert_eq!(ledger.compute_state_merkle_root(), counted);
        ledger.apply_in_memory(
            WalRecord::SetSignalTally {
                last_epoch: None,
                rows: Vec::new(),
            },
            true,
        );
        assert!(ledger.signal_tally.is_empty());
        assert_eq!(ledger.compute_state_merkle_root(), before);
    }
}
