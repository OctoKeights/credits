//! Fixed-input accept and refuse checks for every public consensus decision that is pure.

use std::collections::BTreeMap;

use xcr_crypto::{Keypair, SignatureScheme};
use xcr_ponc::{EpochSettlement, EpochShareDag, PoncVmConfig};
use xcr_types::{
    AccountError, Address, Amount, ChainDomain, EpochId, Hash32, MonetaryPhase, PocketState,
    Transaction, TransactionKind,
};

use crate::bft_dag::{BftDagEngine, DagVertex};
use crate::btc_genesis::{
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules, BITCOIN_HEADER_BYTES,
    BITCOIN_MAINNET_POW_LIMIT_BITS, GENESIS_CHECKPOINT_MIN_LEAD_SECS, MAX_GENESIS_CHAIN_HEADERS,
    MIN_GENESIS_CHAIN_HEADERS, bitcoin_next_work_required, compact_from_bitcoin_target,
    expand_bitcoin_compact_target, mine_bitcoin_header_for_test, verify_bitcoin_header_pow,
    verify_mainnet_genesis_chain,
};
use crate::committee::{QuorumCommittee, QuorumMember};
use crate::consensus_clock::{
    ConsensusClock, MAX_CLOCK_STEP_PER_EPOCH_SECS, ValidatorTimeSample, prove_ungrindable_epoch_seed,
    verify_ungrindable_epoch_seed,
};
use crate::fast_path::{ConsensusError, FastPathEngine};
use crate::governance::{
    ProposalState, SUPERMAJORITY_COMPUTE_BPS, UpgradeGovernanceEngine, effective_governance_weight,
};
use crate::holder_consent::{
    HOLDER_REFUSAL_BPS, HOLDER_SNAPSHOT_EPOCHS, HolderTally, holder_snapshot_epoch, holders_refuse,
};
use crate::lifecycle::{
    EpochLifecycleEngine, GenesisStandbyStatus, MAINNET_GENESIS_UNIX, NetworkProfile,
    VerifiableGenesisBeacon,
};
use crate::rules::{
    PRACTICE_SUPPLY_FLOOR_EPOCH, SUPPLY_FLOOR_BPS, RuleSchedule, signalled_protocol_version,
};
use crate::seal_bft::{
    HandoverCertificate, HandoverVote, MAX_SEAL_TIMEOUT_MS, SealCertificate, SealEngine,
    SealEquivocation, SealPrecommit, SealProposal, SealSafetyState, SealStep, SealTimeouts,
    SealVote, SealVoteKind, seal_handover_message, seal_proposal_message, seal_vote_message,
};
use crate::sharding::{
    ShardConfig, ShardSettlementRoot, ShardedFastPathCluster, assign_validators_to_shards,
    compute_shard_merkle_root,
};
use crate::signing_digest::tx_signing_digest;
use crate::vote_batch::{InclusionProof, MAX_VOTE_BATCH, QuorumCertificate, VoteBatch};
use crate::work_credit::{EndogenousThermodynamicIndex, MICRO_SCALE};

const CHAIN: ChainDomain = ChainDomain::new("xcr-consensus-probe", Hash32([0x11; 32]));

fn miss(what: &str) -> Result<String, String> {
    Err(what.to_owned())
}

fn yes(cond: bool, what: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(what.to_owned()) }
}

/// The consensus pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let mut lines = vec![
        "component xcr-consensus work_credit rules holder_consent btc_genesis governance seal_vote \
         clock lifecycle committee vote_batch bft_dag fast_path sharding signing"
            .to_owned(),
    ];
    lines.push(work_credit()?);
    lines.push(rules()?);
    lines.push(holder_consent()?);
    lines.push(btc_genesis()?);
    lines.push(governance()?);
    lines.push(seal_votes()?);
    lines.push(clock()?);
    lines.push(lifecycle()?);
    lines.push(committee()?);
    lines.push(vote_batch()?);
    lines.push(bft_dag()?);
    lines.push(fast_path()?);
    lines.push(sharding()?);
    lines.push(signing()?);
    Ok(lines)
}

fn work_credit() -> Result<String, String> {
    yes(
        EndogenousThermodynamicIndex::new(0).rate_micros() == 1,
        "consensus.work_credit a zero initial rate was stored as zero",
    )?;
    let start = 1_000_000u64;
    let mut rate = EndogenousThermodynamicIndex::new(start);
    let one = Amount::from_credits(1).ok_or("consensus.work_credit one credit did not fit")?;
    yes(
        rate.observe_epoch(0, one) == start,
        "consensus.work_credit a zero-work epoch moved the rate",
    )?;
    yes(
        rate.observe_epoch(50_000, Amount::ZERO) == start,
        "consensus.work_credit an epoch that paid nothing moved the rate",
    )?;
    let up = rate.observe_epoch(2, one);
    let step = start / 100;
    yes(
        up > start && up <= start + step,
        "consensus.work_credit a non-zero epoch did not move inside the one-percent step",
    )?;
    let before = rate.rate_micros();
    let down = rate.observe_epoch(1, Amount::from_credits(1_000_000).ok_or(
        "consensus.work_credit a million credits did not fit",
    )?);
    let down_step = before / 100;
    yes(
        down < before && down + down_step >= before,
        "consensus.work_credit a downward epoch jumped more than one percent",
    )?;
    let mut spiked = EndogenousThermodynamicIndex::new(start);
    let jumped = spiked.observe_epoch(u128::MAX / 4, Amount::from_bits(1));
    yes(
        jumped > start && jumped <= start + step,
        "consensus.work_credit one epoch jumped more than the documented one-percent step",
    )?;
    let mut floor = EndogenousThermodynamicIndex::new(1);
    let nudged = floor.observe_epoch(1_000, one);
    yes(
        nudged == 1 || nudged == 2,
        "consensus.work_credit a unit rate moved by more than one micro-unit",
    )?;
    let _ = MICRO_SCALE;
    Ok(format!(
        "consensus.work_credit stays_at_zero_work stays_at_zero_credits moves step_le_1pct unit_step={nudged}"
    ))
}

fn rules() -> Result<String, String> {
    for net in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
        yes(
            RuleSchedule::for_network(net).check().is_ok(),
            "consensus.rules a shipped table was refused",
        )?;
    }
    let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let at0 = main.rules_at(EpochId(0));
    let far = main.rules_at(EpochId(u64::MAX));
    yes(
        at0.supply_floor_bps == SUPPLY_FLOOR_BPS && far.supply_floor_bps == SUPPLY_FLOOR_BPS,
        "consensus.rules mainnet supply floor is not 5000 at epoch 0 and at a far epoch",
    )?;
    yes(
        !at0.shielded_pool_deposits && !far.shielded_pool_deposits,
        "consensus.rules mainnet shielded deposits are not closed at epoch 0 and at a far epoch",
    )?;
    yes(
        main.with_local_test_activation(EpochId(1), |r| r.shielded_pool_deposits = true)
            .is_err(),
        "consensus.rules a test activation was accepted on mainnet",
    )?;

    let test = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
    let genesis = test.rules_at(EpochId(0));
    let just_before = test.rules_at(EpochId(PRACTICE_SUPPLY_FLOOR_EPOCH.0 - 1));
    let at_floor = test.rules_at(PRACTICE_SUPPLY_FLOOR_EPOCH);
    let test_far = test.rules_at(EpochId(u64::MAX));
    yes(
        genesis.supply_floor_bps == 0 && just_before.supply_floor_bps == 0,
        "consensus.rules the practice network supply floor is not 0 before its second entry",
    )?;
    yes(
        at_floor.supply_floor_bps == SUPPLY_FLOOR_BPS
            && test_far.supply_floor_bps == SUPPLY_FLOOR_BPS,
        "consensus.rules the practice network supply floor is not 5000 from its second entry on",
    )?;
    yes(
        genesis.shielded_pool_deposits
            && at_floor.shielded_pool_deposits
            && test_far.shielded_pool_deposits,
        "consensus.rules practice-network shielded deposits are not open at epoch 0 and later",
    )?;
    yes(
        test.clone()
            .with_local_test_activation(PRACTICE_SUPPLY_FLOOR_EPOCH, |_| {})
            .is_err(),
        "consensus.rules a test activation at an existing epoch was accepted",
    )?;
    let bumped = test
        .clone()
        .with_local_test_activation(EpochId(PRACTICE_SUPPLY_FLOOR_EPOCH.0 + 1), |r| {
            r.supply_floor_bps = 1;
        })
        .map_err(|e| format!("consensus.rules a later test activation was refused: {e}"))?;
    yes(
        bumped.rules_at(EpochId(PRACTICE_SUPPLY_FLOOR_EPOCH.0 + 1)).supply_floor_bps == 1
            && bumped.rules_at(PRACTICE_SUPPLY_FLOOR_EPOCH).supply_floor_bps == SUPPLY_FLOOR_BPS,
        "consensus.rules a later test activation did not take over only from its epoch",
    )?;

    let dev = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    yes(
        dev.rules_at(EpochId(0)).supply_floor_bps == 0
            && dev.rules_at(EpochId(u64::MAX)).shielded_pool_deposits,
        "consensus.rules the devnet floor or deposits are not the genesis values",
    )?;
    yes(
        dev.clone()
            .with_local_test_signalled_activation(24, EpochId(1), 1, 0, |_| {})
            .is_err(),
        "consensus.rules signal bit 24 was accepted",
    )?;
    yes(
        dev.with_local_test_signalled_activation(0, EpochId(1), 0, 0, |_| {})
            .is_err(),
        "consensus.rules a zero signalling window was accepted",
    )?;

    let mut signalled = test
        .clone()
        .with_local_test_signalled_activation(0, EpochId(10), 1, 0, |r| {
            r.shielded_pool_deposits = false;
        })
        .map_err(|e| format!("consensus.rules a signalled test entry was refused: {e}"))?;
    yes(
        signalled.active_signal_bits_at(EpochId(9)) == 0
            && signalled.active_signal_bits_at(EpochId(10)) == 1,
        "consensus.rules the signal bit was not confined to its window",
    )?;
    let version = signalled_protocol_version(signalled.share_signal_bits_at(EpochId(10)));
    yes(
        version == signalled.max_known_version(),
        "consensus.rules the share version byte is not the highest known version",
    )?;
    signalled.record_epoch_share_signals(EpochId(10), &[(100, 1)]);
    signalled.record_epoch_share_signals(EpochId(10), &[(100, 1)]);
    let (_, rows) = signalled.signal_tally_snapshot();
    let row = rows
        .iter()
        .find(|r| r.version == signalled.max_known_version())
        .ok_or("consensus.rules the signalled tally row is missing")?;
    yes(
        row.yes_weight == 100 && row.locked_at == Some(EpochId(11)),
        "consensus.rules a full yes vote did not lock once, or was counted twice",
    )?;
    yes(
        signalled.rules_at(EpochId(10)).shielded_pool_deposits
            && !signalled.rules_at(EpochId(11)).shielded_pool_deposits,
        "consensus.rules the locked rule did not start at its activation epoch",
    )?;

    let mut failed = test
        .with_local_test_signalled_activation(1, EpochId(10), 1, 0, |r| {
            r.shielded_pool_deposits = false;
        })
        .map_err(|e| format!("consensus.rules a second signalled entry was refused: {e}"))?;
    failed.record_epoch_share_signals(EpochId(10), &[(100, 0)]);
    yes(
        failed.rules_at(EpochId(u64::MAX)).shielded_pool_deposits,
        "consensus.rules a failed signal changed shielded deposits",
    )?;
    let _ = SUPERMAJORITY_COMPUTE_BPS;
    Ok(
        "consensus.rules mainnet_supply_floor=5000 mainnet_shielded_deposits=false \
         testnet_supply_floor=0_to_5000_at_1000000 testnet_shielded_deposits=true \
         signal_lock=accept signal_fail=refuse"
            .to_owned(),
    )
}

fn holder_consent() -> Result<String, String> {
    let pool = 1_000_000u128;
    let tenth = pool * HOLDER_REFUSAL_BPS / 10_000;
    yes(
        !holders_refuse(0, 0, pool),
        "consensus.holder_consent silence refused the change",
    )?;
    yes(
        holders_refuse(0, tenth, pool),
        "consensus.holder_consent a tenth of the pool saying no was accepted",
    )?;
    yes(
        !holders_refuse(0, tenth - 1, pool),
        "consensus.holder_consent one bit under a tenth refused the change",
    )?;
    yes(
        !holders_refuse(400_000, 400_000, pool) && holders_refuse(399_999, 400_000, pool),
        "consensus.holder_consent the yes-versus-no boundary was wrong",
    )?;
    yes(
        !holders_refuse(0, 0, 0),
        "consensus.holder_consent silence on an empty pool refused the change",
    )?;
    yes(
        holders_refuse(0, 1, 0),
        "consensus.holder_consent a no-weight against an empty pool was not a refusal",
    )?;
    yes(
        holder_snapshot_epoch(EpochId(0)) == EpochId(0)
            && holder_snapshot_epoch(EpochId(HOLDER_SNAPSHOT_EPOCHS)) == EpochId(0)
            && holder_snapshot_epoch(EpochId(HOLDER_SNAPSHOT_EPOCHS + 1)) == EpochId(1),
        "consensus.holder_consent the snapshot epoch boundary was wrong",
    )?;
    let mut tally = HolderTally::default();
    yes(
        tally.count([1; 32], tenth as u64, false) && !tally.count([1; 32], tenth as u64, true),
        "consensus.holder_consent a note was counted twice or not at all",
    )?;
    yes(
        tally.refuses(pool),
        "consensus.holder_consent the tally did not refuse after a tenth said no",
    )?;
    yes(
        tally.count([2; 32], (tenth as u64) + 1, true) && !tally.refuses(pool),
        "consensus.holder_consent more yes than no still refused",
    )?;
    Ok("consensus.holder_consent refuse=tenth_and_more_no accept=silence accept=under_tenth accept=yes_ge_no".to_owned())
}

fn header_with_bits(bits: u32) -> [u8; 80] {
    let mut hdr = [0u8; 80];
    hdr[72..76].copy_from_slice(&bits.to_le_bytes());
    hdr
}

fn btc_genesis() -> Result<String, String> {
    yes(
        BitcoinGenesisChainProof::new(Vec::new()).is_err(),
        "consensus.btc_genesis an empty header list was accepted",
    )?;
    yes(
        BitcoinGenesisChainProof::new(vec![[0u8; 80]; MIN_GENESIS_CHAIN_HEADERS - 1]).is_err(),
        "consensus.btc_genesis a header list one short of the minimum was accepted",
    )?;
    let structural = BitcoinGenesisChainProof::new(vec![
        [0u8; 80];
        MIN_GENESIS_CHAIN_HEADERS
    ])
    .map_err(|e| format!("consensus.btc_genesis the minimum-length constructor refused: {e}"))?;
    yes(
        structural.len() == MIN_GENESIS_CHAIN_HEADERS && !structural.is_empty(),
        "consensus.btc_genesis the minimum-length proof did not keep its headers",
    )?;
    yes(
        BitcoinGenesisChainProof::new(vec![[0u8; 80]; MAX_GENESIS_CHAIN_HEADERS + 1]).is_err(),
        "consensus.btc_genesis a proof past 576 headers was accepted",
    )?;
    yes(
        BitcoinGenesisChainProof::from_bytes(&[]).is_none()
            && BitcoinGenesisChainProof::from_bytes(&[0u8; BITCOIN_HEADER_BYTES]).is_none()
            && BitcoinGenesisChainProof::from_bytes(
                &vec![0u8; BITCOIN_HEADER_BYTES * (MIN_GENESIS_CHAIN_HEADERS - 1)],
            )
            .is_none(),
        "consensus.btc_genesis short or partial header bytes were parsed",
    )?;
    let wire = structural.to_bytes();
    yes(
        BitcoinGenesisChainProof::from_bytes(&wire).as_ref() == Some(&structural)
            && BitcoinGenesisChainProof::from_bytes(&wire[..wire.len() - 1]).is_none(),
        "consensus.btc_genesis minimum-length bytes did not round-trip, or a partial tail did",
    )?;
    let unpinned = "this release has no pinned Bitcoin genesis checkpoint, so Mainnet cannot be unlocked with it";
    for now in [0u64, MAINNET_GENESIS_UNIX, MAINNET_GENESIS_UNIX + 1] {
        yes(
            verify_mainnet_genesis_chain(&structural, now) == Err(unpinned),
            "consensus.btc_genesis mainnet accepted a proof while the checkpoint is unpinned",
        )?;
    }

    yes(
        expand_bitcoin_compact_target(0).is_none()
            && expand_bitcoin_compact_target(0x0080_0001).is_none()
            && expand_bitcoin_compact_target(0x2100_0001).is_none(),
        "consensus.btc_genesis a zero, negative, or oversized nBits expanded",
    )?;
    let limit = expand_bitcoin_compact_target(BITCOIN_MAINNET_POW_LIMIT_BITS)
        .ok_or("consensus.btc_genesis the mainnet proof-of-work limit did not expand")?;
    yes(
        compact_from_bitcoin_target(&[0u8; 32]) == 0 && limit.iter().any(|&b| b != 0),
        "consensus.btc_genesis compact form of a zero target was not zero",
    )?;
    yes(
        bitcoin_next_work_required(0, 0, 0, BITCOIN_MAINNET_POW_LIMIT_BITS).is_none()
            && bitcoin_next_work_required(
                BITCOIN_MAINNET_POW_LIMIT_BITS,
                1_000,
                2_000,
                BITCOIN_MAINNET_POW_LIMIT_BITS,
            )
            .is_some(),
        "consensus.btc_genesis retarget accepted a zero target or refused a real one",
    )?;
    yes(
        verify_bitcoin_header_pow(&header_with_bits(0), 0)
            .is_err(),
        "consensus.btc_genesis a header with a zero target passed proof of work",
    )?;
    yes(
        verify_bitcoin_header_pow(&header_with_bits(0x0300_0001), 0).is_err(),
        "consensus.btc_genesis a header above a one-byte target passed proof of work",
    )?;
    yes(
        verify_bitcoin_header_pow(&header_with_bits(0x207f_ffff), 68).is_err(),
        "consensus.btc_genesis a header under the 68-bit floor passed",
    )?;
    let mined = mine_bitcoin_header_for_test([7u8; 32], 1_700_000_000, 0x2000_ffff, 0, 3);
    yes(
        verify_bitcoin_header_pow(&mined, 0).is_ok(),
        "consensus.btc_genesis a header mined at an easy target was refused",
    )?;

    let rules = BitcoinHeaderRules {
        pow_limit_bits: 0x207f_ffff,
        min_zero_bits: 0,
    };
    let g = MAINNET_GENESIS_UNIX;
    let cp_time = (g as i64 - 86_400) as u32;
    let checkpoint = BitcoinCheckpoint::mine_for_test(
        480 * 2_016 + 500,
        cp_time,
        (g as i64 - 86_400 - 500 * 600) as u32,
        0x2000_ffff,
        0,
        4,
    );
    yes(
        checkpoint.check(&rules, g).is_ok(),
        "consensus.btc_genesis a checkpoint dated a day before genesis was refused",
    )?;
    yes(
        checkpoint
            .check(&rules, u64::from(cp_time) + GENESIS_CHECKPOINT_MIN_LEAD_SECS)
            .is_err(),
        "consensus.btc_genesis a checkpoint inside the two-hour lead was accepted",
    )?;
    let easy = BitcoinHeaderRules {
        pow_limit_bits: 0x2000_ffff,
        min_zero_bits: 0,
    };
    let too_easy = BitcoinCheckpoint::mine_for_test(500, cp_time, cp_time - 1_000, 0x207f_ffff, 0, 5);
    yes(
        too_easy.check(&easy, g).is_err(),
        "consensus.btc_genesis a checkpoint easier than the limit was accepted",
    )?;
    let boundary = BitcoinCheckpoint::mine_for_test(2_016, cp_time, cp_time - 1, 0x2000_ffff, 0, 6);
    yes(
        boundary.check(&rules, g).is_err(),
        "consensus.btc_genesis a period-opening checkpoint with a different period start was accepted",
    )?;

    yes(
        structural
            .verify_from_checkpoint(&checkpoint, &rules, g, g + 86_400)
            .is_err(),
        "consensus.btc_genesis zero headers verified against a real checkpoint",
    )?;
    let times: Vec<u32> = (0..MIN_GENESIS_CHAIN_HEADERS as i64)
        .map(|i| (g as i64 + 600 * i) as u32)
        .collect();
    let chain = BitcoinGenesisChainProof::mine_for_test(&checkpoint, &rules, &times, 8);
    let now = g + 600 * MIN_GENESIS_CHAIN_HEADERS as u64;
    let crossing = chain
        .verify_from_checkpoint(&checkpoint, &rules, g, now)
        .map_err(|e| format!("consensus.btc_genesis a minimum valid chain was refused: {e}"))?;
    yes(
        u64::from(crossing.time) >= g
            && chain.len() - 1 - crossing.index >= 6,
        "consensus.btc_genesis the crossing block was not buried under six headers",
    )?;
    let early: Vec<u32> = (0..MIN_GENESIS_CHAIN_HEADERS as i64)
        .map(|i| cp_time + 600 * i as u32)
        .collect();
    let before = BitcoinGenesisChainProof::mine_for_test(&checkpoint, &rules, &early, 9);
    yes(
        before
            .verify_from_checkpoint(&checkpoint, &rules, g, now)
            .is_err(),
        "consensus.btc_genesis a chain dated entirely before genesis was accepted",
    )?;
    yes(
        chain
            .verify_from_checkpoint(&checkpoint, &rules, g, g - 8_000)
            .is_err(),
        "consensus.btc_genesis a header more than two hours ahead was accepted",
    )?;
    Ok("consensus.btc_genesis empty=refuse short=refuse min_constructor=accept unpinned=refuse chain=accept".to_owned())
}

fn governance() -> Result<String, String> {
    yes(
        effective_governance_weight(1_000, 8, 8, 3) == 1_000
            && effective_governance_weight(1_000, 5, 8, 3) == 1_000,
        "consensus.governance a miner inside the lag allowance lost weight",
    )?;
    yes(
        effective_governance_weight(1_000, 4, 8, 3) == 500,
        "consensus.governance one version past the allowance was not halved",
    )?;
    yes(
        effective_governance_weight(1_000, 0, 100, 0) == 0,
        "consensus.governance a lag past 63 bits did not go to zero",
    )?;
    let mut gov = UpgradeGovernanceEngine::new();
    let yes_id = Hash32::from_bytes([1; 32]);
    let no_id = Hash32::from_bytes([2; 32]);
    yes(
        !gov.register_proposal(yes_id, "a".to_owned(), Hash32::from_bytes([3; 32]), EpochId(5), 0, 2),
        "consensus.governance a zero window was registered",
    )?;
    yes(
        gov.register_proposal(yes_id, "a".to_owned(), Hash32::from_bytes([3; 32]), EpochId(5), 1, 2),
        "consensus.governance a fresh proposal was refused",
    )?;
    yes(
        !gov.register_proposal(yes_id, "a".to_owned(), Hash32::from_bytes([3; 32]), EpochId(5), 1, 2),
        "consensus.governance a duplicate proposal was registered",
    )?;
    yes(
        gov.register_proposal(no_id, "b".to_owned(), Hash32::from_bytes([4; 32]), EpochId(5), 1, 2),
        "consensus.governance a second proposal was refused",
    )?;
    yes(
        gov.proposal(&yes_id).is_some_and(|p| p.approval_bps() == 0)
            && gov.proposal(&Hash32::from_bytes([9; 32])).is_none(),
        "consensus.governance an empty tally was not zero, or a missing proposal was returned",
    )?;
    gov.on_epoch_finalized(EpochId(4), 1_000, &[(yes_id, 900)]);
    yes(
        matches!(
            gov.proposal(&yes_id).map(|p| p.state),
            Some(ProposalState::Signaling { .. })
        ),
        "consensus.governance a proposal moved before its window",
    )?;
    gov.on_epoch_finalized(EpochId(5), 1_000, &[(yes_id, 900), (no_id, 700)]);
    yes(
        gov.proposal(&yes_id).is_some_and(|p| {
            p.state
                == ProposalState::LockedIn {
                    activates_at_epoch: EpochId(8)
                }
        }),
        "consensus.governance 90 percent did not lock in",
    )?;
    yes(
        gov.proposal(&no_id).is_some_and(|p| {
            p.state
                == ProposalState::Rejected {
                    achieved_bps: 7_000
                }
        }),
        "consensus.governance 70 percent was not rejected",
    )?;
    gov.on_epoch_finalized(EpochId(7), 1_000, &[]);
    yes(
        matches!(
            gov.proposal(&yes_id).map(|p| p.state),
            Some(ProposalState::LockedIn { .. })
        ),
        "consensus.governance the proposal activated during its grace period",
    )?;
    gov.on_epoch_finalized(EpochId(8), 1_000, &[]);
    yes(
        gov.proposal(&yes_id).is_some_and(|p| {
            p.state
                == ProposalState::Activated {
                    activated_at_epoch: EpochId(8)
                }
        }),
        "consensus.governance the proposal did not activate at the end of the grace period",
    )?;
    Ok("consensus.governance weight=full_then_half proposal=lock_and_reject grace=holds activation=accept".to_owned())
}

fn ed25519(seed: u8) -> Keypair {
    Keypair::from_seed(SignatureScheme::Ed25519, [seed; 32])
}

fn committee_of(kps: &[Keypair], weight: u64) -> QuorumCommittee {
    let members = kps
        .iter()
        .map(|kp| QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight,
            wan_rtt_ms: 20,
        })
        .collect();
    QuorumCommittee::new(EpochId(1), members)
}

fn sign_vote(kp: &mut Keypair, kind: SealVoteKind, seal: Option<&Hash32>) -> SealVote {
    let state = Hash32::from_bytes([5; 32]);
    let message = seal_vote_message(&CHAIN, EpochId(1), 0, kind, seal, &state);
    SealVote {
        epoch: EpochId(1),
        round: 0,
        kind,
        seal_id: seal.copied(),
        state_root: state,
        validator: kp.address(),
        signature: kp.sign(message.as_bytes()).to_bytes(),
    }
}

fn seal_votes() -> Result<String, String> {
    yes(
        SealVoteKind::from_u8(1) == Some(SealVoteKind::Prevote)
            && SealVoteKind::from_u8(2) == Some(SealVoteKind::Precommit)
            && SealVoteKind::from_u8(0).is_none()
            && SealVoteKind::from_u8(3).is_none(),
        "consensus.seal_bft vote kind bytes were decoded wrong",
    )?;
    let mut timeouts = SealTimeouts::default();
    yes(
        timeouts.for_step(SealStep::Propose, 0) >= 1,
        "consensus.seal_bft a timeout was zero",
    )?;
    timeouts.propose_ms = 0;
    yes(
        timeouts.for_step(SealStep::Propose, 0) == 1,
        "consensus.seal_bft a zero propose timeout was not raised to one millisecond",
    )?;
    timeouts.propose_ms = u64::MAX;
    yes(
        timeouts.for_step(SealStep::Propose, u32::MAX) == MAX_SEAL_TIMEOUT_MS,
        "consensus.seal_bft a huge timeout was not capped",
    )?;

    let mut a = ed25519(0x21);
    let b = ed25519(0x22);
    let one = committee_of(std::slice::from_ref(&a), 100);
    let seal = Hash32::from_bytes([0x22; 32]);
    let other = Hash32::from_bytes([0x23; 32]);
    let vote = sign_vote(&mut a, SealVoteKind::Prevote, Some(&seal));
    yes(
        vote.verify(&CHAIN, &one) == Some(100),
        "consensus.seal_bft a member's own vote was refused",
    )?;
    let mut bad = vote.clone();
    bad.signature.clear();
    yes(
        bad.verify(&CHAIN, &one).is_none(),
        "consensus.seal_bft an empty signature was accepted",
    )?;
    let other_committee = committee_of(std::slice::from_ref(&b), 100);
    yes(
        vote.verify(&CHAIN, &other_committee).is_none(),
        "consensus.seal_bft a vote verified against a different committee",
    )?;
    let mut wrong_epoch = vote.clone();
    wrong_epoch.epoch = EpochId(2);
    yes(
        wrong_epoch.verify(&CHAIN, &one).is_none(),
        "consensus.seal_bft a vote for another epoch was accepted",
    )?;
    let mut encoded = Vec::new();
    vote.encode_into(&mut encoded);
    let mut pos = 0usize;
    yes(
        SealVote::decode_from(&encoded, &mut pos).as_ref() == Some(&vote) && pos == encoded.len(),
        "consensus.seal_bft a vote did not round-trip",
    )?;
    yes(
        SealVote::decode_from(&encoded[..encoded.len().saturating_sub(1)], &mut 0).is_none(),
        "consensus.seal_bft a truncated vote was decoded",
    )?;

    let message = seal_proposal_message(&CHAIN, EpochId(1), 0, None, &seal);
    let proposal = SealProposal {
        epoch: EpochId(1),
        round: 0,
        valid_round: None,
        seal_id: seal,
        proposer: a.address(),
        signature: a.sign(message.as_bytes()).to_bytes(),
    };
    yes(
        proposal.verify_signature(&CHAIN, &one),
        "consensus.seal_bft the proposer's signature was refused",
    )?;
    let mut unsigned = proposal.clone();
    unsigned.signature.clear();
    yes(
        !unsigned.verify_signature(&CHAIN, &one),
        "consensus.seal_bft an unsigned proposal was accepted",
    )?;

    let precommit = sign_vote(&mut a, SealVoteKind::Precommit, Some(&seal));
    let cert = SealCertificate {
        epoch: EpochId(1),
        round: 0,
        seal_id: seal,
        precommits: vec![SealPrecommit {
            validator: a.address(),
            state_root: precommit.state_root,
            signature: precommit.signature.clone(),
        }],
    };
    yes(
        cert.verify(&CHAIN, &one),
        "consensus.seal_bft a single member above the quorum threshold was refused",
    )?;
    yes(
        !(SealCertificate {
            precommits: Vec::new(),
            ..cert.clone()
        })
        .verify(&CHAIN, &one),
        "consensus.seal_bft an empty certificate was accepted",
    )?;
    let state_root = precommit.state_root;
    yes(
        cert.attests_state_root(&one, &state_root) && !cert.attests_state_root(&one, &Hash32::ZERO),
        "consensus.seal_bft the state-root attestation was wrong",
    )?;
    let first = sign_vote(&mut a, SealVoteKind::Prevote, Some(&seal));
    let second = sign_vote(&mut a, SealVoteKind::Prevote, Some(&other));
    let equiv = SealEquivocation::Vote { first, second };
    yes(
        equiv.verify(&CHAIN, &one) == Some(a.address()),
        "consensus.seal_bft two conflicting votes were not an equivocation",
    )?;
    let same = sign_vote(&mut a, SealVoteKind::Prevote, Some(&seal));
    let again = same.clone();
    yes(
        SealEquivocation::Vote {
            first: same,
            second: again,
        }
        .verify(&CHAIN, &one)
        .is_none(),
        "consensus.seal_bft two identical votes were called an equivocation",
    )?;

    let handover = HandoverVote {
        from_epoch: EpochId(0),
        from_seal_id: seal,
        to_epoch: EpochId(2),
        to_seal_id: other,
        validator: a.address(),
        signature: {
            let msg = seal_handover_message(&CHAIN, EpochId(0), &seal, EpochId(2), &other);
            a.sign(msg.as_bytes()).to_bytes()
        },
    };
    yes(
        handover.verify(&CHAIN, &one) == Some(100),
        "consensus.seal_bft a handover vote was refused",
    )?;
    let mut early = handover.clone();
    early.to_epoch = EpochId(0);
    yes(
        early.verify(&CHAIN, &one).is_none(),
        "consensus.seal_bft a handover that does not move forward was accepted",
    )?;
    yes(
        HandoverCertificate::from_votes(&CHAIN, &one, &[]).is_none(),
        "consensus.seal_bft an empty handover became a certificate",
    )?;
    let certificate = HandoverCertificate::from_votes(&CHAIN, &one, &[handover])
        .ok_or("consensus.seal_bft a quorum handover was refused")?;
    yes(
        certificate.verify(&CHAIN, &one),
        "consensus.seal_bft the handover certificate did not verify",
    )?;

    let safety = SealSafetyState {
        epoch: EpochId(4),
        locked: Some((2, seal)),
        signed: BTreeMap::from([((1, SealVoteKind::Precommit), Some(other))]),
    };
    let bytes = safety.encode();
    yes(
        SealSafetyState::decode(&bytes) == Some(safety),
        "consensus.seal_bft a safety state did not round-trip",
    )?;
    let mut extra = bytes.clone();
    extra.push(0);
    yes(
        SealSafetyState::decode(&extra).is_none() && SealSafetyState::decode(&[]).is_none(),
        "consensus.seal_bft a trailing or empty safety state was decoded",
    )?;

    yes(
        SealEngine::new(CHAIN, QuorumCommittee::new(EpochId(1), Vec::new()), &seal, None, SealTimeouts::default())
            .is_none(),
        "consensus.seal_bft an empty committee started an engine",
    )?;
    let mut engine = SealEngine::new(CHAIN, one.clone(), &seal, Some(a.address()), SealTimeouts::default())
        .ok_or("consensus.seal_bft a one-member engine was refused")?;
    let good = sign_vote(&mut a, SealVoteKind::Prevote, Some(&seal));
    yes(
        !engine.holds_vote(&good),
        "consensus.seal_bft a vote was held before it arrived",
    )?;
    let _ = engine.on_vote(good.clone());
    yes(
        engine.holds_vote(&good),
        "consensus.seal_bft a valid vote was not kept",
    )?;
    let ignored = engine.on_vote(bad);
    yes(
        ignored.is_empty(),
        "consensus.seal_bft an unsigned vote produced an action",
    )?;
    let mut fresh = SealEngine::new(CHAIN, one, &seal, Some(a.address()), SealTimeouts::default())
        .ok_or("consensus.seal_bft a second engine was refused")?;
    let _ = fresh.on_proposal(unsigned, true);
    yes(
        fresh.proposal(0).is_none(),
        "consensus.seal_bft an unsigned proposal was stored",
    )?;
    let _ = fresh.on_proposal(proposal, true);
    yes(
        fresh.proposal(0).is_some(),
        "consensus.seal_bft the proposer's proposal was dropped",
    )?;
    Ok("consensus.seal_bft vote=accept vote=refuse certificate=accept certificate=refuse handover=accept engine=accept".to_owned())
}

fn clock() -> Result<String, String> {
    let mut clk = ConsensusClock::new(1_000);
    yes(
        clk.advance_from_quorum(EpochId(1), &[], 1).is_none()
            && clk.advance_from_quorum(
                EpochId(1),
                &[ValidatorTimeSample {
                    validator: Address::from_bytes([1; 32]),
                    weight: 1,
                    reported_unix: 2_000,
                }],
                0,
            )
            .is_none(),
        "consensus.clock an empty sample or a zero threshold moved the clock",
    )?;
    let samples = [
        ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 1,
            reported_unix: 0,
        },
        ValidatorTimeSample {
            validator: Address::from_bytes([2; 32]),
            weight: 1,
            reported_unix: 5_000,
        },
        ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 100,
            reported_unix: 9_000,
        },
    ];
    yes(
        clk.advance_from_quorum(EpochId(1), &samples, 3).is_none(),
        "consensus.clock a duplicated validator was counted twice and reached quorum",
    )?;
    let past = [
        ValidatorTimeSample {
            validator: Address::from_bytes([3; 32]),
            weight: 1,
            reported_unix: 0,
        },
        ValidatorTimeSample {
            validator: Address::from_bytes([4; 32]),
            weight: 1,
            reported_unix: 0,
        },
    ];
    let stepped = clk
        .advance_from_quorum(EpochId(1), &past, 2)
        .ok_or("consensus.clock a two-sample quorum was refused")?;
    yes(
        stepped == 1_000 + 1,
        "consensus.clock a past median was not clamped to one second forward",
    )?;
    let mut ahead = ConsensusClock::new(1_000);
    let future = [
        ValidatorTimeSample {
            validator: Address::from_bytes([1; 32]),
            weight: 1,
            reported_unix: u64::MAX,
        },
        ValidatorTimeSample {
            validator: Address::from_bytes([2; 32]),
            weight: 1,
            reported_unix: u64::MAX,
        },
    ];
    let capped = ahead
        .advance_from_quorum(EpochId(2), &future, 2)
        .ok_or("consensus.clock a future quorum was refused")?;
    yes(
        capped == 1_000 + MAX_CLOCK_STEP_PER_EPOCH_SECS,
        "consensus.clock one epoch jumped more than 180 seconds",
    )?;

    let prev = Hash32::from_bytes([1; 32]);
    let cert = Hash32::from_bytes([2; 32]);
    let root = Hash32::from_bytes([3; 32]);
    let proof = prove_ungrindable_epoch_seed(&prev, EpochId(3), &cert, &root, 513);
    yes(
        verify_ungrindable_epoch_seed(&prev, &cert, &root, &proof),
        "consensus.clock a 513-step seed proof was refused",
    )?;
    let mut tampered = proof.clone();
    tampered.output_seed = Hash32::from_bytes([9; 32]);
    yes(
        !verify_ungrindable_epoch_seed(&prev, &cert, &root, &tampered),
        "consensus.clock a seed proof with the wrong output was accepted",
    )?;
    if let Some(slot) = tampered.checkpoints.first_mut() {
        *slot = Hash32::from_bytes([8; 32]);
    }
    tampered.output_seed = proof.output_seed;
    yes(
        !verify_ungrindable_epoch_seed(&prev, &cert, &root, &tampered),
        "consensus.clock a seed proof with a bad checkpoint was accepted",
    )?;
    let zero = prove_ungrindable_epoch_seed(&prev, EpochId(3), &cert, &root, 0);
    yes(
        zero.checkpoints.is_empty() && verify_ungrindable_epoch_seed(&prev, &cert, &root, &zero),
        "consensus.clock a zero-iteration seed proof was refused",
    )?;
    yes(
        !verify_ungrindable_epoch_seed(&Hash32::from_bytes([4; 32]), &cert, &root, &zero),
        "consensus.clock a seed proof verified against the wrong previous seed",
    )?;
    Ok("consensus.clock quorum=accept short=refuse step_le_180 seed=accept seed=refuse".to_owned())
}

fn lifecycle() -> Result<String, String> {
    yes(
        NetworkProfile::Mainnet.seed_nodes().len() == 5
            && NetworkProfile::LocalDevnet.seed_nodes().is_empty()
            && NetworkProfile::Mainnet.run() == 1
            && NetworkProfile::TestnetBeta.run() == 5,
        "consensus.lifecycle seed nodes or the practice-network run were wrong",
    )?;
    yes(
        NetworkProfile::Mainnet.genesis_hash() != NetworkProfile::TestnetBeta.genesis_hash(),
        "consensus.lifecycle mainnet and the practice network hashed to the same genesis",
    )?;
    let before = VerifiableGenesisBeacon::evaluate_genesis_standby(MAINNET_GENESIS_UNIX - 1, None, None);
    yes(
        matches!(
            before,
            GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining: 1,
                ..
            }
        ),
        "consensus.lifecycle one second before genesis was not a one-second countdown",
    )?;
    yes(
        matches!(
            VerifiableGenesisBeacon::evaluate_genesis_standby(MAINNET_GENESIS_UNIX, Some("  "), Some("ok")),
            GenesisStandbyStatus::AwaitingPublicBeacon { .. }
        ),
        "consensus.lifecycle a blank randomness anchor was treated as ready",
    )?;
    let ready = VerifiableGenesisBeacon::evaluate_genesis_standby(
        MAINNET_GENESIS_UNIX,
        Some("Ab"),
        Some("headline"),
    );
    let GenesisStandbyStatus::ReadyToLaunch(beacon) = ready else {
        return miss("consensus.lifecycle a present anchor was not ready");
    };
    let other = VerifiableGenesisBeacon {
        public_headline: "different".to_owned(),
        ..beacon.clone()
    };
    yes(
        beacon.derive_epoch0_seed() == other.derive_epoch0_seed(),
        "consensus.lifecycle the headline changed the epoch-0 seed",
    )?;
    let phase = MonetaryPhase::Phase1Bootstrap {
        epoch: EpochId(0),
        circulating_supply: Amount::ZERO,
        total_burned: Amount::ZERO,
    };
    yes(
        beacon.verify_zero_premine(&phase),
        "consensus.lifecycle a zero-premine beacon was refused",
    )?;
    let mut empty = beacon.clone();
    empty.external_randomness_hex.clear();
    yes(
        !empty.verify_zero_premine(&phase),
        "consensus.lifecycle an empty anchor passed the premine check",
    )?;
    let minted = MonetaryPhase::Phase1Bootstrap {
        epoch: EpochId(0),
        circulating_supply: Amount::from_bits(1),
        total_burned: Amount::ZERO,
    };
    yes(
        !beacon.verify_zero_premine(&minted),
        "consensus.lifecycle a non-zero supply passed the premine check",
    )?;
    let structural = BitcoinGenesisChainProof::new(vec![[0u8; 80]; MIN_GENESIS_CHAIN_HEADERS])
        .map_err(|e| format!("consensus.lifecycle the header constructor refused: {e}"))?;
    yes(
        VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(MAINNET_GENESIS_UNIX, &structural).is_err(),
        "consensus.lifecycle mainnet unlocked without a pinned checkpoint",
    )?;
    let mut engine = EpochLifecycleEngine::from_fair_genesis(beacon);
    let dag = EpochShareDag::new(
        EpochId(0),
        engine.current_epoch_seed,
        3,
        PoncVmConfig::devnet_profile(),
    );
    let report = engine.advance_epoch(&dag, Amount::ZERO, 0, &[]);
    yes(
        report.closed_epoch == EpochId(0)
            && report.next_epoch == EpochId(1)
            && report.work_rate_micros == 1_000_000,
        "consensus.lifecycle an empty epoch moved the work rate or did not advance",
    )?;
    Ok("consensus.lifecycle standby=countdown ready=accept premine=accept premine=refuse empty_epoch=rate_stays".to_owned())
}

fn committee() -> Result<String, String> {
    let mut dropped = QuorumCommittee::new(
        EpochId(1),
        vec![QuorumMember {
            address: Address::from_bytes([1; 32]),
            public_key: ed25519(1).public_key(),
            weight: 0,
            wan_rtt_ms: 1,
        }],
    );
    yes(
        dropped.members().is_empty() && dropped.total_weight() == 0,
        "consensus.committee a zero-weight member was kept",
    )?;
    yes(
        dropped.get_member(&Address::from_bytes([1; 32])).is_none(),
        "consensus.committee a dropped member was still found",
    )?;
    let hybrid = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x44; 32]);
    let bundle = hybrid
        .hybrid_key_bundle()
        .ok_or("consensus.committee the hybrid key had no bundle")?;
    yes(
        !dropped.attach_key_bundle(bundle),
        "consensus.committee an empty committee recorded a key bundle",
    )?;
    let plain = ed25519(0x45);
    let mut mixed = QuorumCommittee::new(
        EpochId(3),
        vec![
            QuorumMember {
                address: hybrid.address(),
                public_key: hybrid.public_key(),
                weight: 10,
                wan_rtt_ms: 5,
            },
            QuorumMember {
                address: plain.address(),
                public_key: plain.public_key(),
                weight: 10,
                wan_rtt_ms: 5,
            },
        ],
    );
    yes(
        mixed.members_missing_key_bundles().contains(&hybrid.address())
            && !mixed
                .members_missing_key_bundles()
                .contains(&plain.address()),
        "consensus.committee hybrid members were not the ones missing a bundle",
    )?;
    let bundle = hybrid
        .hybrid_key_bundle()
        .ok_or("consensus.committee the hybrid key had no bundle")?;
    yes(
        mixed.attach_key_bundle(bundle),
        "consensus.committee a matching hybrid bundle was refused",
    )?;
    yes(
        !mixed.attach_key_bundle(bundle),
        "consensus.committee the same bundle was recorded twice",
    )?;
    yes(
        mixed.members_missing_key_bundles().is_empty(),
        "consensus.committee a recorded hybrid member was still missing a bundle",
    )?;
    yes(
        mixed.get_member(&plain.address()).is_some()
            && mixed.get_member(&Address::from_bytes([9; 32])).is_none(),
        "consensus.committee member lookup was wrong",
    )?;
    yes(
        mixed.quorum_threshold() == (20 * 2) / 3 + 1,
        "consensus.committee the quorum threshold was not floor(2W/3)+1",
    )?;

    let (settlement, directory) = capped_settlement();
    let seed = Hash32::from_bytes([9; 32]);
    let elected = QuorumCommittee::elect_by_weighted_lottery_capped(
        EpochId(2),
        &settlement,
        &directory,
        &seed,
        4,
    );
    let again = QuorumCommittee::elect_by_weighted_lottery_capped(
        EpochId(2),
        &settlement,
        &directory,
        &seed,
        4,
    );
    yes(
        elected.members().len() == 4
            && elected.members().iter().map(|m| m.weight).collect::<Vec<_>>()
                == again.members().iter().map(|m| m.weight).collect::<Vec<_>>(),
        "consensus.committee the same seed did not elect the same weights",
    )?;
    let total: u128 = elected.members().iter().map(|m| u128::from(m.weight)).sum();
    let max = elected.members().iter().map(|m| u128::from(m.weight)).max().unwrap_or(0);
    yes(
        total > max * 3,
        "consensus.committee one member kept more than a third of a four-member committee",
    )?;
    let empty = QuorumCommittee::elect_by_weighted_lottery(
        EpochId(2),
        &settlement,
        &[],
        &seed,
    );
    yes(
        empty.members().is_empty(),
        "consensus.committee an empty directory still elected someone",
    )?;
    Ok("consensus.committee zero_weight=drop bundle=accept bundle=refuse cap=under_one_third empty_directory=refuse".to_owned())
}

fn capped_settlement() -> (EpochSettlement, Vec<(Address, xcr_crypto::PublicKey, u16)>) {
    let weights = [1_000u64, 1, 1, 1];
    let kps: Vec<Keypair> = (0..4).map(|i| ed25519(0x30 + i)).collect();
    let mut directory: Vec<_> = kps
        .iter()
        .map(|kp| (kp.address(), kp.public_key(), 10u16))
        .collect();
    directory.sort_by_key(|row| row.0);
    let payouts = kps
        .iter()
        .zip(weights)
        .map(|(kp, weight)| (kp.address(), Amount::from_bits(1), weight))
        .collect();
    (
        EpochSettlement {
            epoch: EpochId(1),
            minted_emission: Amount::ZERO,
            worker_fee_pool: Amount::ZERO,
            endurance_drip: Amount::ZERO,
            endurance_deposited: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts,
        },
        directory,
    )
}

fn vote_batch() -> Result<String, String> {
    let id = Hash32::from_bytes([1; 32]);
    let other = Hash32::from_bytes([2; 32]);
    yes(
        VoteBatch::new(Vec::new()).is_none(),
        "consensus.vote_batch an empty batch was accepted",
    )?;
    yes(
        VoteBatch::new(vec![id; MAX_VOTE_BATCH + 1]).is_none(),
        "consensus.vote_batch a batch past 1024 ids was accepted",
    )?;
    let batch = VoteBatch::new(vec![id, other])
        .ok_or("consensus.vote_batch a two-id batch was refused")?;
    yes(
        batch.proof(2).is_none(),
        "consensus.vote_batch a proof past the last leaf was returned",
    )?;
    let proof = batch
        .proof(0)
        .ok_or("consensus.vote_batch the first leaf had no proof")?;
    yes(
        proof.root_for(&id) == Some(batch.root()),
        "consensus.vote_batch the inclusion proof did not rebuild the root",
    )?;
    let mut past = proof.clone();
    past.index = 2;
    yes(
        past.root_for(&id).is_none(),
        "consensus.vote_batch an index past the leaf count rebuilt a root",
    )?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.push(11);
    yes(
        InclusionProof::decode_from(&bytes, &mut 0).is_none(),
        "consensus.vote_batch a proof deeper than 10 siblings was decoded",
    )?;

    let mut kp = ed25519(0x51);
    let mut other_kp = ed25519(0x52);
    let committee = QuorumCommittee::new(
        EpochId(1),
        vec![
            QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 50,
                wan_rtt_ms: 20,
            },
            QuorumMember {
                address: other_kp.address(),
                public_key: other_kp.public_key(),
                weight: 50,
                wan_rtt_ms: 20,
            },
        ],
    );
    let sig = batch.sign(&mut kp, &CHAIN, EpochId(1));
    let vote = batch
        .vote(0, kp.address(), &sig)
        .ok_or("consensus.vote_batch a signed leaf did not become a vote")?;
    yes(
        vote.verify(&CHAIN, &committee, &id, None) == Some(50),
        "consensus.vote_batch a member's batch signature was refused",
    )?;
    let mut unsigned = vote.clone();
    unsigned.signature.clear();
    yes(
        unsigned.verify(&CHAIN, &committee, &id, None).is_none(),
        "consensus.vote_batch an empty batch signature was accepted",
    )?;
    let one = QuorumCertificate {
        epoch: EpochId(1),
        votes: vec![vote.clone()],
    };
    yes(
        !one.verify(&CHAIN, &committee, &id, None),
        "consensus.vote_batch one half-weight vote reached quorum",
    )?;
    let second_sig = batch.sign(&mut other_kp, &CHAIN, EpochId(1));
    let second = batch
        .vote(0, other_kp.address(), &second_sig)
        .ok_or("consensus.vote_batch the second signature did not become a vote")?;
    let both = QuorumCertificate {
        epoch: EpochId(1),
        votes: vec![vote, second],
    };
    yes(
        both.verify(&CHAIN, &committee, &id, None),
        "consensus.vote_batch two half-weight votes did not reach quorum",
    )?;
    yes(
        !(QuorumCertificate {
            epoch: EpochId(2),
            ..both
        })
        .verify(&CHAIN, &committee, &id, None),
        "consensus.vote_batch a certificate from another epoch was accepted",
    )?;
    let mut wide = EpochId(1).0.to_le_bytes().to_vec();
    wide.extend_from_slice(&513u16.to_le_bytes());
    yes(
        QuorumCertificate::decode_from(&wide, &mut 0).is_none(),
        "consensus.vote_batch a certificate with 513 votes was decoded",
    )?;
    Ok("consensus.vote_batch empty=refuse one=accept proof=accept tampered=refuse quorum=both_sides".to_owned())
}

fn bft_dag() -> Result<String, String> {
    let kps: Vec<Keypair> = (1..=3).map(ed25519).collect();
    let committee = QuorumCommittee::new(
        EpochId(1),
        kps.iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 1,
                wan_rtt_ms: 10,
            })
            .collect(),
    );
    yes(
        committee.quorum_threshold() == 3,
        "consensus.bft_dag three unit weights did not need every member",
    )?;
    let mut dag = BftDagEngine::new(committee);
    let anchor = DagVertex::new(0, kps[0].address(), Vec::new(), Vec::new());
    yes(
        dag.insert_vertex(anchor.clone()),
        "consensus.bft_dag a well-formed vertex was refused",
    )?;
    let mut forged = anchor.clone();
    forged.id = Hash32::ZERO;
    yes(
        !dag.insert_vertex(forged),
        "consensus.bft_dag a vertex with the wrong id was accepted",
    )?;
    let missing = DagVertex::new(
        1,
        kps[0].address(),
        vec![Hash32::from_bytes([9; 32])],
        Vec::new(),
    );
    yes(
        !dag.insert_vertex(missing),
        "consensus.bft_dag a vertex with a missing parent was accepted",
    )?;
    let mut round1 = Vec::new();
    for kp in &kps {
        let vertex = DagVertex::new(1, kp.address(), vec![anchor.id], Vec::new());
        yes(
            dag.insert_vertex(vertex.clone()),
            "consensus.bft_dag a round-1 vertex on the anchor was refused",
        )?;
        round1.push(vertex);
    }
    for kp in &kps[..2] {
        yes(
            dag.insert_vertex(DagVertex::new(2, kp.address(), vec![round1[0].id], Vec::new())),
            "consensus.bft_dag a round-2 vertex was refused",
        )?;
    }
    yes(
        !dag.is_committed_3round(&anchor.id),
        "consensus.bft_dag two of three round-2 votes committed the anchor",
    )?;
    yes(
        dag.insert_vertex(DagVertex::new(
            2,
            kps[2].address(),
            vec![round1[0].id],
            Vec::new(),
        )),
        "consensus.bft_dag the last round-2 vertex was refused",
    )?;
    yes(
        dag.is_committed_3round(&anchor.id)
            && !dag.is_committed_3round(&Hash32::from_bytes([7; 32])),
        "consensus.bft_dag a full round-2 quorum did not commit, or an unknown anchor did",
    )?;
    Ok("consensus.bft_dag insert=accept forged=refuse missing_parent=refuse commit=both_sides".to_owned())
}

fn fast_transfer(
    kp: &mut Keypair,
    from: Address,
    nonce: u64,
    amount: Amount,
    fee: Amount,
    tag: u8,
) -> Transaction {
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: Address::from_bytes([0x88; 32]),
        stealth_view_tag: tag,
        amount,
        fee,
        nonce,
        commitment: Hash32::from_bytes([tag; 32]),
        innocence_nullifier: None,
    };
    let id = tx_signing_digest(&CHAIN, &kind);
    Transaction {
        id,
        kind,
        signature_bytes: kp.sign(id.as_bytes()).to_bytes(),
    }
}

fn fast_path() -> Result<String, String> {
    let mut validators: Vec<Keypair> = (1..=3).map(|i| ed25519(0x60 + i)).collect();
    let committee = QuorumCommittee::new(
        EpochId(1),
        validators
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 40,
            })
            .collect(),
    );
    let mut engine = FastPathEngine::new(committee, CHAIN);
    let min = engine.fee_controller.base_fee();
    let vault = Transaction {
        id: Hash32::ZERO,
        kind: TransactionKind::VaultEmergencyCancel {
            vault_owner: Address::from_bytes([1; 32]),
            withdrawal_id: 1,
            fee: min,
            nonce: 0,
        },
        signature_bytes: Vec::new(),
    };
    let mut signers: Vec<(Address, Keypair)> = validators
        .iter()
        .map(|kp| (kp.address(), ed25519(0)))
        .collect();
    // The signers above were built from a zero seed. Rebuild them from the same seeds as the committee.
    signers.clear();
    for (i, kp) in validators.iter_mut().enumerate() {
        let seed = 0x61 + i as u8;
        signers.push((kp.address(), ed25519(seed)));
        let _ = kp;
    }
    yes(
        matches!(
            engine.execute_1rtt_transfer(&vault, &mut signers, 1),
            Err(ConsensusError::NotFastPathTransaction)
        ),
        "consensus.fast_path a vault cancel was treated as a fast transfer",
    )?;
    let stranger = Address::from_bytes([0x71; 32]);
    let cheap = Transaction {
        id: tx_signing_digest(
            &CHAIN,
            &TransactionKind::FastTransfer {
                from: stranger,
                to_stealth: Address::from_bytes([2; 32]),
                stealth_view_tag: 1,
                amount: Amount::from_bits(1),
                fee: Amount::ZERO,
                nonce: 0,
                commitment: Hash32::from_bytes([3; 32]),
                innocence_nullifier: None,
            },
        ),
        kind: TransactionKind::FastTransfer {
            from: stranger,
            to_stealth: Address::from_bytes([2; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_bits(1),
            fee: Amount::ZERO,
            nonce: 0,
            commitment: Hash32::from_bytes([3; 32]),
            innocence_nullifier: None,
        },
        signature_bytes: Vec::new(),
    };
    yes(
        matches!(
            engine.execute_1rtt_transfer(&cheap, &mut signers, 1),
            Err(ConsensusError::FeeBelowMinimum { .. })
        ),
        "consensus.fast_path a zero fee was not below the minimum",
    )?;
    let mut alice = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x72; 32]);
    let alice_addr = engine.register_pocket(
        alice.public_key(),
        PocketState::new(
            Amount::from_credits(10).ok_or("consensus.fast_path ten credits did not fit")?,
            Amount::from_credits(1_000).ok_or("consensus.fast_path a thousand credits did not fit")?,
        ),
    );
    let unknown_kind_id = tx_signing_digest(
        &CHAIN,
        &TransactionKind::FastTransfer {
            from: stranger,
            to_stealth: Address::from_bytes([2; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_bits(1),
            fee: min,
            nonce: 0,
            commitment: Hash32::from_bytes([4; 32]),
            innocence_nullifier: None,
        },
    );
    let unknown = Transaction {
        id: unknown_kind_id,
        kind: TransactionKind::FastTransfer {
            from: stranger,
            to_stealth: Address::from_bytes([2; 32]),
            stealth_view_tag: 1,
            amount: Amount::from_bits(1),
            fee: min,
            nonce: 0,
            commitment: Hash32::from_bytes([4; 32]),
            innocence_nullifier: None,
        },
        signature_bytes: Vec::new(),
    };
    yes(
        matches!(
            engine.execute_1rtt_transfer(&unknown, &mut signers, 1),
            Err(ConsensusError::UnknownAccount(_))
        ),
        "consensus.fast_path an unregistered account was not refused",
    )?;
    let mut bad = fast_transfer(
        &mut alice,
        alice_addr,
        0,
        Amount::from_credits(1).ok_or("consensus.fast_path one credit did not fit")?,
        min,
        5,
    );
    bad.signature_bytes.clear();
    yes(
        matches!(
            engine.execute_1rtt_transfer(&bad, &mut signers, 1),
            Err(ConsensusError::InvalidClientSignature)
        ),
        "consensus.fast_path an empty signature was accepted",
    )?;
    let early = fast_transfer(
        &mut alice,
        alice_addr,
        5,
        Amount::from_credits(1).ok_or("consensus.fast_path one credit did not fit")?,
        min,
        6,
    );
    yes(
        matches!(
            engine.execute_1rtt_transfer(&early, &mut signers, 1),
            Err(ConsensusError::AccountFailure(AccountError::InvalidNonce { .. }))
        ),
        "consensus.fast_path nonce 5 was accepted on a fresh pocket",
    )?;
    let overspent = fast_transfer(
        &mut alice,
        alice_addr,
        0,
        Amount::from_credits(100).ok_or("consensus.fast_path one hundred credits did not fit")?,
        min,
        7,
    );
    yes(
        matches!(
            engine.execute_1rtt_transfer(&overspent, &mut signers, 1),
            Err(ConsensusError::AccountFailure(AccountError::InsufficientBalance { .. }))
        ),
        "consensus.fast_path a transfer larger than the balance was accepted",
    )?;
    let mut bob = Keypair::from_seed(SignatureScheme::PocketSchnorr25519, [0x73; 32]);
    let bob_addr = engine.register_pocket(
        bob.public_key(),
        PocketState::new(
            Amount::from_credits(10).ok_or("consensus.fast_path ten credits did not fit")?,
            Amount::from_credits(1).ok_or("consensus.fast_path one credit did not fit")?,
        ),
    );
    let over_limit = fast_transfer(
        &mut bob,
        bob_addr,
        0,
        Amount::from_credits(2).ok_or("consensus.fast_path two credits did not fit")?,
        min,
        8,
    );
    yes(
        matches!(
            engine.execute_1rtt_transfer(&over_limit, &mut signers, 1),
            Err(ConsensusError::AccountFailure(
                AccountError::DailyPocketLimitExceeded { .. }
            ))
        ),
        "consensus.fast_path a transfer over the daily limit was accepted",
    )?;
    let one_signer = fast_transfer(
        &mut alice,
        alice_addr,
        0,
        Amount::from_credits(1).ok_or("consensus.fast_path one credit did not fit")?,
        min,
        9,
    );
    yes(
        matches!(
            engine.execute_1rtt_transfer(&one_signer, &mut signers[..1], 1),
            Err(ConsensusError::InsufficientQuorumWeight { .. })
        ),
        "consensus.fast_path one validator of three formed a quorum",
    )?;
    let paid = fast_transfer(
        &mut alice,
        alice_addr,
        0,
        Amount::from_credits(1).ok_or("consensus.fast_path one credit did not fit")?,
        min,
        9,
    );
    let cert = engine
        .execute_1rtt_transfer(&paid, &mut signers, 1)
        .map_err(|_| "consensus.fast_path a funded transfer with a full committee was refused")?;
    yes(
        cert.signed_weight >= cert.quorum_threshold
            && cert.quorum_certificate.verify(&CHAIN, &engine.committee, &paid.id, None),
        "consensus.fast_path the certificate did not verify",
    )?;
    let clash = fast_transfer(
        &mut alice,
        alice_addr,
        0,
        Amount::from_credits(1).ok_or("consensus.fast_path one credit did not fit")?,
        min,
        10,
    );
    yes(
        matches!(
            engine.execute_1rtt_transfer(&clash, &mut signers, 1),
            Err(ConsensusError::EquivocationDetected { .. })
        ),
        "consensus.fast_path a second spend of the same nonce was not an equivocation",
    )?;
    Ok("consensus.fast_path vault=refuse fee=refuse unknown=refuse signature=refuse nonce=refuse balance=refuse daily=refuse quorum=both_sides equivocation=refuse".to_owned())
}

fn sharding() -> Result<String, String> {
    yes(
        ShardConfig::new(9).is_none()
            && ShardConfig::new(0).is_some()
            && ShardConfig::new(8).is_some(),
        "consensus.sharding the prefix-bit bounds were wrong",
    )?;
    let one = ShardConfig::new(0).ok_or("consensus.sharding zero prefix bits were refused")?;
    let two = ShardConfig::new(1).ok_or("consensus.sharding one prefix bit was refused")?;
    yes(
        one.shard_for_address(&Address::from_bytes([0xff; 32])) == 0,
        "consensus.sharding a single shard did not own every address",
    )?;
    yes(
        two.shard_for_address(&Address::from_bytes([0x00; 32])) == 0
            && two.shard_for_address(&Address::from_bytes([0x80; 32])) == 1,
        "consensus.sharding the high bit did not select the second shard",
    )?;
    yes(
        compute_shard_merkle_root(&[]) == Hash32::ZERO,
        "consensus.sharding an empty shard set did not hash to zero",
    )?;
    let left = ShardSettlementRoot {
        shard_id: 0,
        settled_tx_count: 0,
        collected_fees: Amount::ZERO,
        shard_tx_root: Hash32::from_bytes([1; 32]),
    };
    let right = ShardSettlementRoot {
        shard_id: 1,
        ..left.clone()
    };
    yes(
        compute_shard_merkle_root(std::slice::from_ref(&left)) != Hash32::ZERO
            && compute_shard_merkle_root(std::slice::from_ref(&left))
                != compute_shard_merkle_root(std::slice::from_ref(&right)),
        "consensus.sharding two shard roots hashed the same, or the root was zero",
    )?;
    let assigned = assign_validators_to_shards(EpochId(1), &Hash32::from_bytes([1; 32]), &[], one, 1);
    yes(
        assigned.len() == 1 && assigned[0].members().is_empty(),
        "consensus.sharding an empty validator list did not yield one empty committee",
    )?;
    let mut cluster = ShardedFastPathCluster::new(
        one,
        vec![QuorumCommittee::new(EpochId(1), Vec::new())],
        CHAIN,
    );
    let kp = ed25519(0x81);
    let (shard, addr) = cluster.register_pocket(
        kp.public_key(),
        PocketState::new(Amount::from_bits(1), Amount::from_bits(1)),
    );
    yes(
        shard == 0 && cluster.pocket_state(&addr).is_some(),
        "consensus.sharding a registered pocket was not found on its shard",
    )?;
    yes(
        cluster.pocket_state(&Address::from_bytes([2; 32])).is_none(),
        "consensus.sharding a missing pocket was returned",
    )?;
    let mut signers = vec![Vec::new()];
    let empty = cluster.execute_parallel_wave(&[], &mut signers, 0);
    yes(
        empty.certificates.is_empty() && empty.shard_roots.len() == 1,
        "consensus.sharding an empty wave did not settle one empty shard",
    )?;
    let vault = Transaction {
        id: Hash32::ZERO,
        kind: TransactionKind::VaultEmergencyCancel {
            vault_owner: addr,
            withdrawal_id: 1,
            fee: Amount::from_bits(1),
            nonce: 0,
        },
        signature_bytes: Vec::new(),
    };
    let refused = cluster.execute_parallel_wave(&[vault], &mut signers, 0);
    yes(
        matches!(
            refused.certificates.first(),
            Some((0, Err(ConsensusError::NotFastPathTransaction)))
        ),
        "consensus.sharding a vault cancel on a shard was not refused",
    )?;
    Ok("consensus.sharding prefix=0_to_8 empty_root=zero wave=accept vault=refuse".to_owned())
}

fn signing() -> Result<String, String> {
    let from = Address::from_bytes([1; 32]);
    let kind = |nonce: u64| TransactionKind::FastTransfer {
        from,
        to_stealth: Address::from_bytes([2; 32]),
        stealth_view_tag: 1,
        amount: Amount::from_bits(1),
        fee: Amount::from_bits(1),
        nonce,
        commitment: Hash32::from_bytes([3; 32]),
        innocence_nullifier: None,
    };
    let same = tx_signing_digest(&CHAIN, &kind(0));
    yes(
        same == tx_signing_digest(&CHAIN, &kind(0))
            && same != tx_signing_digest(&CHAIN, &kind(1)),
        "consensus.signing the digest was not stable, or a nonce change did not move it",
    )?;
    let vault = TransactionKind::VaultEmergencyCancel {
        vault_owner: from,
        withdrawal_id: 1,
        fee: Amount::from_bits(1),
        nonce: 0,
    };
    yes(
        tx_signing_digest(&CHAIN, &vault) != same,
        "consensus.signing a vault cancel hashed like a fast transfer",
    )?;
    Ok("consensus.signing same=stable nonce=differs kind=differs".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
