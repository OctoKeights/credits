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
use xcr_types::{Address, Amount, Hash32, PocketState};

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
    pub registered_epoch: u64,
}

impl StoredOnchainHandle {
    /// Returns `true` once `current_epoch >= registered_epoch + lease_epochs + grace_epochs`,
    /// releasing handles abandoned by dead/lost keys back into the human-readable namespace
    /// (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    #[inline]
    pub const fn is_lease_expired(
        &self,
        current_epoch: u64,
        lease_epochs: u64,
        grace_epochs: u64,
    ) -> bool {
        current_epoch
            >= self
                .registered_epoch
                .saturating_add(lease_epochs)
                .saturating_add(grace_epochs)
    }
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
