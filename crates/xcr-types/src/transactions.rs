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

//! Transactions, their kinds, and the monetary phase they run in.

use super::*;

/// The monetary phase. There is one, from epoch 0. Purchasing power is the sealed work rate,
/// not a basket of prices, and not a loan between people.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonetaryPhase {
    /// Credits earned through Proof of Network Compute from genesis, with no premine.
    Phase1Bootstrap {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
    },
}

/// Layer-1 transaction payload variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransactionKind {
    /// Single-owner 1-RTT Fast-Path payment (~150-250 ms deterministic settlement).
    FastTransfer {
        from: Address,
        to_stealth: Address,
        stealth_view_tag: u8,
        amount: Amount,
        fee: Amount,
        nonce: u64,
        commitment: Hash32,
        innocence_nullifier: Option<Hash32>,
    },
    /// Shared/stateful Vault time-locked withdrawal initiation (routes via 3-round BFT DAG).
    VaultQueueWithdrawal {
        vault_owner: Address,
        destination: Address,
        amount: Amount,
        fee: Amount,
        nonce: u64,
    },
    /// Emergency cancellation of a pending Vault withdrawal (routes via 3-round BFT DAG).
    VaultEmergencyCancel {
        vault_owner: Address,
        withdrawal_id: u64,
        fee: Amount,
        nonce: u64,
    },
}

/// Signed Layer-1 Credits transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub id: Hash32,
    pub kind: TransactionKind,
    pub signature_bytes: Vec<u8>,
}

impl Transaction {
    /// Returns `true` if this transaction touches only single-owner `Pocket` state
    /// and therefore qualifies for 1-RTT Fast-Path finality (~150-250 ms, zero MEV).
    pub const fn is_single_owner_fast_path(&self) -> bool {
        matches!(self.kind, TransactionKind::FastTransfer { .. })
    }

    pub const fn fee(&self) -> Amount {
        match &self.kind {
            TransactionKind::FastTransfer { fee, .. }
            | TransactionKind::VaultQueueWithdrawal { fee, .. }
            | TransactionKind::VaultEmergencyCancel { fee, .. } => *fee,
        }
    }
}
