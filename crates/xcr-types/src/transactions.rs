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

/// Objective on-chain decentralization metrics gating Phase 1 -> Phase 2 activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaturityMetrics {
    pub active_compute_nodes: u32,
    pub distinct_autonomous_systems: u32,
    pub consecutive_deep_epochs: u32,
}

impl MaturityMetrics {
    pub const MIN_NODES_FOR_PHASE2: u32 = 10_000;
    pub const MIN_ASNS_FOR_PHASE2: u32 = 500;
    pub const MIN_DEEP_EPOCHS: u32 = 43_200; // ~30 days of 1-minute epochs

    pub const fn can_activate_phase2(&self) -> bool {
        self.active_compute_nodes >= Self::MIN_NODES_FOR_PHASE2
            && self.distinct_autonomous_systems >= Self::MIN_ASNS_FOR_PHASE2
            && self.consecutive_deep_epochs >= Self::MIN_DEEP_EPOCHS
    }
}

/// Option C Phased Monetary Policy state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonetaryPhase {
    /// Phase 1: Zero-oracle scarce sound money earned 100% via PoNC from Genesis (`0 XCR` premine).
    Phase1Bootstrap {
        epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
    },
    /// Phase 2: Unlocks >=200% over-collateralized Reserve Vaults tracking a Global CPI Basket.
    Phase2GlobalBasket {
        epoch: EpochId,
        basket_index_micros: u64,
        min_collateral_ratio_bps: u32,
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
