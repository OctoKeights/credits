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

#![forbid(unsafe_code)]
//! Rolling Compute-Elected Quorum, **1-RTT Single-Owner Fast Path (~150–250 ms)**,
//! **3-Round Uncertified Pipelined BFT DAG (~450 ms)**, and **Phase-2 Over-Collateralized
//! Reserve Vaults (`GlobalBasketOracle` + Integer `PidRateController`)**.

pub mod btc_genesis;
pub mod consensus_clock;
pub mod governance;
pub mod holder_consent;
pub mod lifecycle;
pub mod reserve_vault;
pub mod rules;
pub mod seal_bft;
pub mod sharding;
pub mod vote_batch;

pub use vote_batch::{
    BatchVote, InclusionProof, MAX_VOTE_BATCH, QuorumCertificate, VerifiedVoteCache, VoteBatch,
    batch_vote_message,
};

pub use btc_genesis::{
    BITCOIN_HEADER_BYTES, BITCOIN_MAINNET_HEADER_RULES, BITCOIN_MAINNET_POW_LIMIT_BITS,
    BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS, BITCOIN_RETARGET_INTERVAL, BITCOIN_TARGET_TIMESPAN_SECS,
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules,
    GENESIS_CHECKPOINT_MIN_LEAD_SECS, GENESIS_CROSSING_CONFIRMATIONS, GenesisCrossing,
    MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_BTC_GENESIS_CROSSING, MAINNET_BTC_HEADER_MIN_ZERO_BITS,
    MAINNET_CHECKPOINT_MAX_LEAD_SECS, MAINNET_CHECKPOINT_MIN_LEAD_SECS, MAX_GENESIS_CHAIN_HEADERS,
    MIN_GENESIS_CHAIN_HEADERS, bitcoin_block_hash_from_hex, bitcoin_header_bits,
    bitcoin_header_time, bitcoin_next_work_required, bitcoin_sha256d, compact_from_bitcoin_target,
    expand_bitcoin_compact_target, mine_bitcoin_header_for_test, verify_bitcoin_header_pow,
    verify_mainnet_genesis_chain,
};
pub use seal_bft::{
    HandoverCertificate, HandoverSignature, HandoverVote, MAX_PROPOSAL_ROUNDS_AHEAD,
    MAX_SEAL_SIGNATURE_BYTES, SealAction, SealCertificate, SealEngine, SealEquivocation,
    SealPrecommit, SealProposal, SealSafetyState, SealStep, SealTimeouts, SealVote, SealVoteKind,
    seal_handover_message, seal_proposal_message, seal_vote_message,
};

pub use consensus_clock::{
    ConsensusClock, DEFAULT_SEED_VDF_ITERATIONS, MAX_CLOCK_STEP_PER_EPOCH_SECS,
    ValidatorTimeSample, VdfSeedProof, prove_ungrindable_epoch_seed, verify_ungrindable_epoch_seed,
};
pub use governance::{
    DEFAULT_ACTIVATION_GRACE_EPOCHS, DEFAULT_SIGNALING_WINDOW_EPOCHS, DEFAULT_ZOMBIE_VERSION_LAG,
    ProposalState, SUPERMAJORITY_COMPUTE_BPS, UpgradeGovernanceEngine, UpgradeProposal,
    effective_governance_weight,
};
pub use lifecycle::{
    BOOTSTRAP_INTRODUCER_HINTS_MAINNET, BOOTSTRAP_INTRODUCER_HINTS_TESTNET, EpochLifecycleEngine,
    EpochTransitionReport, GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX,
    MAINNET_SEED_NODES, NetworkProfile, PRACTICE_NETWORK_RUN, SEED_NODE_REGIONS,
    TESTNET_SEED_NODES, VerifiableGenesisBeacon,
};
pub use reserve_vault::{
    BasketObservation, BasketWeights, EndogenousThermodynamicIndex, GlobalBasketOracle,
    LIQUIDATION_THRESHOLD_BPS, MIN_MINT_COLLATERAL_BPS, PidRateController, ReserveError,
    ReserveVault, ReserveVaultEngine,
};
pub use rules::{
    Activation, COMMITTEE_DECODE_BOUND, CancelWindowRules, HEIR_CLAIM_WINDOW_EPOCHS,
    SignalTallyRow,
    HandleExpiryRules, KeyRotationRules, LegacyWindowRules, PRACTICE_SUPPLY_FLOOR_EPOCH,
    ProtocolRules, RuleEntry, RuleSchedule, SHIELDED_DEPOSITS_CLOSED, SIGNAL_VERSION_SHIFT,
    SUPPLY_FLOOR_BPS, SignalledDeploymentStatus, signalled_protocol_version,
};
pub use sharding::{
    ShardConfig, ShardSettlementRoot, ShardedFastPathCluster, WaveExecutionSummary,
    assign_validators_to_shards, compute_shard_merkle_root,
};

use std::collections::{BTreeMap, BTreeSet, HashMap};

use xcr_crypto::{
    HybridKeyBundle, Keypair, PublicKey, Signature, SignatureScheme, SpendSignatureError,
    chain_domain_hash, domain_hash, verify_account_spend,
};
use xcr_ponc::{EpochSettlement, EpochShareDag};
use xcr_types::{
    AccountError, Address, Amount, ChainDomain, DynamicFeeController, EpochId, FeeSplit, Hash32,
    PocketState, Transaction, TransactionKind,
};

mod bft_dag;
mod committee;
mod fast_path;
mod signing_digest;

pub use bft_dag::*;
pub use committee::*;
pub use fast_path::*;
pub use signing_digest::*;

#[cfg(test)]
mod robustness_tests;
#[cfg(test)]
mod tests;
