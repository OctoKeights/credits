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

//! How each stored object is laid out inside a write-ahead log record: one line per field,
//! in the order the fields are stored.
//!
//! The record table (`wal_table`) names these for the fields of each record. The objects that
//! belong to one feature have their layouts in that feature's module.

use xcr_codec::struct_codec;
use xcr_contracts::wire::{Addr, Amt, Flag, Hash, Opt, Pubkey, Raw, U8, U16, U64, ZeroIsUnset};
use xcr_crypto::STEALTH_URI_MAX_LEN;
use xcr_types::{PendingWithdrawal, PocketState, VaultState};

use crate::records::{
    StoredDeed, StoredDepositFilter, StoredDrop, StoredEndorsement, StoredGroupPledge,
    StoredHeldPayment, StoredHtlc, StoredLiquidityPool, StoredOnchainHandle, StoredOrder,
    StoredPayChannel, StoredPoll, StoredScriptVault, StoredSessionState, StoredToken,
};
use crate::wal_fields::{ANY, Counted16, Fixed, Many, Text8, Text16};

struct_codec! {
    /// A Pocket's balance, nonce, daily spending and spare commitment.
    pub(crate) Pocket for PocketState {
        balance: Amt, nonce: U64, daily_spent: Amt, daily_limit: Amt, current_day: U64,
        aux_commitment: ZeroIsUnset,
    }
}

struct_codec! {
    pub(crate) Htlc for StoredHtlc {
        escrow_id: Hash, sender: Addr, recipient: Addr, amount: Amt, hashlock: Hash,
        expiry_unix: U64, status: U8, revealed_preimage: Opt(Raw),
    }
}

struct_codec! {
    pub(crate) PayChan for StoredPayChannel {
        channel_id: Hash, payer: Addr, payer_pubkey: Pubkey, payee: Addr, deposit: Amt,
        expiry_unix: U64, closed: Flag, settled_amount: Amt,
    }
}

struct_codec! {
    pub(crate) ScriptVault for StoredScriptVault {
        vault_id: Hash, depositor: Addr, script_hash: Hash, amount: Amt, spent: Flag,
    }
}

struct_codec! {
    pub(crate) Session for StoredSessionState {
        session_id: Hash, cumulative_spent: Amt, revoked: Flag,
    }
}

struct_codec! {
    pub(crate) Token for StoredToken {
        asset_id: Hash, issuer: Addr, ticker: Text8(1..=12), total_supply: U64, decimals: U8,
    }
}

struct_codec! {
    pub(crate) Pledge for StoredGroupPledge {
        group_pledge_id: Hash, creator: Addr, beneficiary: Addr, title: Text8(1..=48),
        goal_amount: Amt, deadline_unix: U64, status: U8, pledges: Counted16(ANY, (Addr, Amt)),
    }
}

struct_codec! {
    /// A limit order. Refused if it is open with units left and no price, or an open bid
    /// whose total cost does not fit in a `u64`.
    pub(crate) Order for StoredOrder {
        order_id: Hash, seq_priority: U64, maker: Addr, asset_id: Hash, is_sell_asset: Flag,
        remaining_units: U64, price_bits_per_unit: U64, escrowed_xcr: Amt, closed: Flag,
    } accept order_is_valid
}

impl Fixed for Order {
    const BYTES: usize = 130;
}

fn order_is_valid(o: &StoredOrder) -> bool {
    if o.closed {
        return true;
    }
    let priced = o.remaining_units == 0 || o.price_bits_per_unit != 0;
    let cost_fits = o.is_sell_asset
        || o.remaining_units
            .checked_mul(o.price_bits_per_unit)
            .is_some();
    priced && cost_fits
}

/// Orders a record adds or changes.
pub(crate) const ORDERS: Many<Order> = Many(Order);

struct_codec! {
    pub(crate) Handle for StoredOnchainHandle {
        name: Text8(3..=24), owner: Addr, owner_pubkey: Pubkey,
        stealth_uri: Text16(STEALTH_URI_MAX_LEN), registered_epoch: U64,
    }
}

struct_codec! {
    pub(crate) Deed for StoredDeed {
        deed_id: Hash, issuer: Addr, owner: Addr, collection: Text8(1..=24),
        title: Text8(1..=48), content_hash: Hash,
    }
}

struct_codec! {
    pub(crate) Endorsement for StoredEndorsement {
        endorsement_id: Hash, endorser: Addr, subject: Addr, schema: Text8(1..=32),
        claim_commitment: Hash, expiry_unix: U64, revoked: Flag,
    }
}

struct_codec! {
    pub(crate) Poll for StoredPoll {
        poll_id: Hash, proposer: Addr, title: Text8(1..=48), param_key: Text8(1..=40),
        param_value: U64, deadline_unix: U64, votes: Counted16(ANY, (Addr, U8)),
    }
}

struct_codec! {
    pub(crate) DepositFilter for StoredDepositFilter {
        owner: Addr, min_deposit: Amt, strict_allowlist_only: Flag, allowlist: Many(Addr),
    }
}

struct_codec! {
    pub(crate) LiquidityPool for StoredLiquidityPool {
        asset_id: Hash, reserve_xcr: Amt, reserve_asset: U64, total_lp_shares: U64,
    }
}

struct_codec! {
    pub(crate) HeldPayment for StoredHeldPayment {
        claim_id: Hash, sender: Addr, recipient: Addr, amount: Amt, expiry_unix: U64,
        closed: Flag,
    }
}

struct_codec! {
    pub(crate) DropEntry for StoredDrop {
        drop_id: Hash, creator: Addr, each_amount: Amt, remaining_claims: U16,
        claim_key_root: Hash, expiry_unix: U64, claimants: Counted16(ANY, Addr),
    }
}

struct_codec! {
    /// A withdrawal waiting out a Savings Vault's time lock.
    pub(crate) Pending for PendingWithdrawal {
        id: U64, destination: Addr, amount: Amt, unlock_at_ms: U64,
    }
}

struct_codec! {
    /// A Savings Vault with its queued withdrawals.
    pub(crate) Vault for VaultState {
        balance: Amt, timelock_ms: U64, guardian_threshold: U8, pq_guardian_root: Hash,
        next_withdrawal_id: U64, pending: Counted16(ANY, Pending),
    }
}
