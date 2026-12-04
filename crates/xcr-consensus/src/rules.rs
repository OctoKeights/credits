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

//! **Protocol rules by epoch (`RuleSchedule`)**.
//!
//! Every consensus check that a future upgrade might change asks for the rules in force at an
//! epoch ([`RuleSchedule::rules_at`]) instead of reading a constant. An upgrade adds a new
//! [`RuleEntry`] to a network's table with its [`Activation`], and nodes running that release
//! switch at the same epoch, while replaying older history keeps the older rules. See
//! `docs/UPGRADES.md` for the process.
//!
//! Only rules an upgrade may change live here. Constitutional values (the emission schedule and
//! maximum supply, the 0% premine, and the absence of freeze or clawback; see
//! `xcr_sdk::check_poll_parameter`) are never part of a rule table. Other constants
//! that no upgrade has needed yet stay where they are, and move into [`ProtocolRules`] in the
//! release that first changes them.

use xcr_ponc::PoncVmConfig;
use xcr_types::{BITS_PER_CREDIT, EpochId, MIN_BASE_FEE_BITS};

use crate::{MAX_COMMITTEE_MEMBERS, NetworkProfile};

/// Signal bits at or above this one are not deployment bits: the top byte of a share's
/// `signal_bits` carries the highest protocol version its miner's release knows
/// ([`RuleSchedule::share_signal_bits_at`]). Deployments use bits `0..24`.
pub const SIGNAL_VERSION_SHIFT: u32 = 24;

/// The protocol version a share's `signal_bits` say its miner runs: the top byte, `0` for a
/// share from a release that does not say (`EdgeRelay` and proving work, and releases before
/// stale-version weighting).
pub const fn signalled_protocol_version(signal_bits: u32) -> u16 {
    (signal_bits >> SIGNAL_VERSION_SHIFT) as u16
}

/// Upper bound for decoding committee and validator-bundle lists from peers and disk. Every
/// rule table keeps `max_committee_members` at or below it ([`RuleSchedule::check`]), so raising
/// the committee cap past this also means raising this bound in the same release.
pub const COMMITTEE_DECODE_BOUND: usize = 64;

/// The values of every upgradeable consensus rule at one protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolRules {
    /// Protocol version: `1` at genesis, `+1` for each later entry in a network's table.
    pub version: u16,
    /// Smallest fee, in bits, any transaction or contract call may pay.
    pub min_base_fee_bits: u64,
    /// Largest committee that votes on finality in one epoch.
    pub max_committee_members: usize,
    /// Leading zero bits a `CpuVm` PoNC share digest needs.
    pub min_cpu_zero_bits: u32,
    /// Memory-hard PoNC CPU VM profile miners and validators run.
    pub ponc_vm: PoncVmConfig,
    /// Accounts must use a quantum-safe (hybrid) spend key to register or be gossiped.
    pub hybrid_accounts_only: bool,
    /// Advisory polls (polls, votes, delegation) are accepted. They change no rule. Mainnet
    /// never has it: its rules change only through compute-signalled upgrades.
    pub polls_enabled: bool,
    /// Largest offline allowance, in bits: money an account locks so that only payments signed
    /// offline can spend it (`docs/OFFLINE.md`). `0` turns offline allowances off. It caps what
    /// anyone can lose by accepting one offline payment.
    pub max_offline_allowance_bits: u64,
    /// Limits on the cancel window a sender may put on a cancellable send.
    pub cancel_window: CancelWindowRules,
    /// A share's rewards go only where its miner chose. A share whose work commits to a reward
    /// address (`xcr_ponc::ComputeShare::reward`) pays only the key with that address, and a
    /// share that commits to none pays only its author's own key. Without it, reward-bound shares
    /// are refused and any reward key may be named next to a share.
    pub reward_bound_shares: bool,
    /// Bounds on inactivity and live-veto grace epochs for `LegacySplitPolicy` plans.
    pub legacy_window: LegacyWindowRules,
    /// Whether P2P fiat escrows may use the legacy dev/testnet hardcoded demo mediator key.
    /// Always `false` on Mainnet so no public constant can ever co-sign an escrow.
    pub demo_fiat_mediator_enabled: bool,
    /// Whether 8-round SHA-256 `WorkProof::RecursiveZkState` shares are accepted into the Epoch Share-DAG.
    pub recursive_zk_fold_enabled: bool,
    /// Whether autonomous per-epoch `Q8.8` Share-DAG difficulty scaling & Dead-Man silence decay
    /// (`xcr_ponc::DynamicDifficultyController`) are active (`docs/LONG_TERM_SUSTAINABILITY.md` §3).
    pub dynamic_ponc_difficulty: bool,
    /// Maximum basis-point share (`0..=10_000`) of epoch settlement & committee weight that
    /// `RecursiveZkState` proofs may claim when CPU miners participate (`3_000` = `30%` on Mainnet).
    pub max_zk_work_share_bps: u16,
    /// The supply floor (`docs/LONG_TERM_SUSTAINABILITY.md` #16), in basis points of everything
    /// ever issued. When non-zero, fees burn at the seal instead of when they are charged: each
    /// seal splits the fees it settles with `FeeSplit::compute_with_supply_guard`, and while
    /// supply (everything issued less everything burned) is below this share of everything
    /// issued, the `15%` burn goes to the Security Endurance Pool instead. `0`: no floor, and
    /// each fee's burn is taken when it is charged.
    pub supply_floor_bps: u16,
    /// When the network frees an `@name.xcr` handle held by an abandoned wallet, and whether an
    /// owner may release one (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
    pub handle_expiry: HandleExpiryRules,
    /// A vault emergency cancel or legacy-claim veto may be signed by a stateless hybrid guardian
    /// key (Schnorr + ML-DSA-65, `xcr_sdk::guardian_keys::StatelessGuardianKey`) as well as by a
    /// stateful `WOTS+` one (`docs/LONG_TERM_SUSTAINABILITY.md` #20).
    pub stateless_guardian_keys: bool,
    /// How long, in epochs after an estate is distributed, each named heir has to claim their
    /// share before the shares nobody claimed go to the heirs who did, pro rata
    /// (`docs/LONG_TERM_SUSTAINABILITY.md` #19, `CascadingEstateEscrow`). `0`: off, and every
    /// share stays where it was paid.
    pub heir_claim_window_epochs: u64,
    /// When the shielded pool's note tree is full (`2^32` notes), the next note starts a new
    /// tree (an era) instead of the pool refusing it; the full tree's root stays an accepted
    /// anchor, so its notes stay spendable (`MultiEraNoteForest`,
    /// `docs/LONG_TERM_SUSTAINABILITY.md` #17). Without it, a full tree stops the pool.
    pub pool_note_eras: bool,
    /// Each seal's time moves past the previous seal's by at least a second and at most three
    /// epoch lengths, and a seal dated exactly at that cap may lag the clocks (consensus time
    /// catching up after a halt); proposers date seals the same way (`judge_seal`,
    /// `docs/CONSENSUS_PONC.md` §4.2.5, `docs/LONG_TERM_SUSTAINABILITY.md` #10). Without it a
    /// seal's time only may not go back, and a quorum with spoofed clocks can move it any distance.
    pub seal_time_cap: bool,
    /// Shielded-pool deposits are accepted: a pool transaction that moves XCR in from a Pocket
    /// (`docs/ZK_COMPLIANCE.md` §3). Off on Mainnet at genesis. Deposits open there only through
    /// a later signalled entry (`docs/UPGRADES.md` §3), once an external audit of `xcr-stark`
    /// has signed off. Spends inside the pool and withdrawals from it are never gated by this:
    /// a note that exists can always be spent.
    pub shielded_pool_deposits: bool,
    /// Whether an account may change its key in place, and the limits on a change
    /// (`docs/KEY_ROTATION_PLAN.md`, `docs/FORMAL_SPECIFICATION.md` §8.5). Every network
    /// launches with [`KeyRotationRules::OFF`]; it switches on only through a signalled upgrade
    /// that adds a rule entry with [`KeyRotationRules::DEPLOYMENT`] (`docs/UPGRADES.md` §3).
    pub key_rotation: KeyRotationRules,
    /// Each seal records its compute and fees in the ledger, and the ledger records the epoch
    /// the release keys retire at once the Phase 2 thresholds are met
    /// (`xcr_state::release_handover`, `docs/UPGRADES.md` §11). The node updater takes the
    /// handover from the ledger, so a node that joins from a snapshot knows it too.
    pub records_release_handover: bool,
    /// Shielded-pool spends are final when the committee certifies their nullifiers in one
    /// round trip, and every epoch seal must list every pool spend its committee voted for
    /// (`docs/CONSENSUS_PONC.md` §4.3.1). Without it a pool spend is a contract operation that
    /// confirms at the seal.
    pub fast_pool_spends: bool,
}

/// In-place key changes (`docs/KEY_ROTATION_PLAN.md`).
///
/// While [`Self::enabled`] is off, nodes refuse every key change and escape-key registration,
/// no key record exists, and every check of "may this key act for this address" is exactly
/// "this key hashes to this address".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRotationRules {
    /// Key changes and escape-key registrations are accepted.
    pub enabled: bool,
    /// Only key changes signed by the account's escape key are accepted: a change signed by the
    /// outgoing key is refused. For the day hybrid signatures can be forged, when a forger's
    /// routine key change would otherwise beat the owner's (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 7). An account can opt into the same rule for itself when it registers its
    /// escape key.
    pub escape_signed_only: bool,
    /// How many epochs before the epoch a key-change certificate names it may already run.
    pub max_future_epochs: u64,
    /// How many epochs after the epoch a certificate names it may still run.
    pub max_age_epochs: u64,
}

impl KeyRotationRules {
    /// No key changes: every network's rules until a signalled upgrade switches them on.
    pub const OFF: Self = Self {
        enabled: false,
        escape_signed_only: false,
        max_future_epochs: 0,
        max_age_epochs: 0,
    };
    /// What the key-rotation deployment switches on: key changes signed by the outgoing key or
    /// the escape key, a certificate running from one hour (60 epochs) before the epoch it
    /// names to one day (1,440 epochs) after it.
    pub const DEPLOYMENT: Self = Self {
        enabled: true,
        escape_signed_only: false,
        max_future_epochs: 60,
        max_age_epochs: 1_440,
    };
    /// [`Self::DEPLOYMENT`] with only escape-signed key changes: what a later deployment
    /// switches on if hybrid signatures are found forgeable.
    pub const ESCAPE_SIGNED_ONLY: Self = Self {
        escape_signed_only: true,
        ..Self::DEPLOYMENT
    };
}

/// What a node answers, and a wallet says, when a shielded-pool deposit is refused because
/// [`ProtocolRules::shielded_pool_deposits`] is off.
pub const SHIELDED_DEPOSITS_CLOSED: &str = "shielded deposits open after the external audit of \
     the shielded pool's proof system; until then this network accepts no deposits into the \
     pool (spending and withdrawing notes that exist still work)";

/// The heirs' claim window Mainnet launches with: two years of one-minute epochs, the same
/// value as `xcr_state::DEFAULT_HEIR_CLAIM_WINDOW_EPOCHS`.
pub const HEIR_CLAIM_WINDOW_EPOCHS: u64 = 1_051_200;

/// How `@name.xcr` handles return to the open namespace (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
///
/// A handle stays with its wallet until the owner releases it. The network frees it only when
/// the wallet holding it has no XCR in its Pocket or Savings Vault **and** has shown no signed
/// activity for `dormancy_epochs + grace_epochs`. A wallet with funds, including one kept in
/// cold storage, keeps its handle indefinitely without renewing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleExpiryRules {
    /// Epochs without signed activity after which an empty wallet's handle becomes due to be
    /// freed. `0` turns handle expiry and release requests off (the practice network's genesis
    /// rules, which predate them).
    pub dormancy_epochs: u64,
    /// Further epochs after `dormancy_epochs` before the handle is actually freed, so an owner
    /// who returns at the last moment, or a payment on its way, still keeps it.
    pub grace_epochs: u64,
}

impl HandleExpiryRules {
    /// No expiry and no release request: the practice network before its second rule entry.
    pub const OFF: Self = Self {
        dormancy_epochs: 0,
        grace_epochs: 0,
    };
    /// Five years of dormancy (`2,628,000` epochs, `DEFAULT_HANDLE_LEASE_EPOCHS`) plus a 30-day
    /// grace period (`43,200` epochs).
    pub const FIVE_YEARS: Self = Self {
        dormancy_epochs: 2_628_000,
        grace_epochs: 43_200,
    };

    /// Whether handles can be released and freed under these rules.
    #[inline]
    pub const fn is_on(&self) -> bool {
        self.dormancy_epochs != 0
    }

    /// Epochs without signed activity, grace included, before an empty wallet's handle is freed.
    #[inline]
    pub const fn total_epochs(&self) -> u64 {
        self.dormancy_epochs.saturating_add(self.grace_epochs)
    }
}

/// Allowed inactivity and live-cancel grace epoch bounds for multi-recipient `LegacySplitPolicy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyWindowRules {
    pub min_inactivity_epochs: u64,
    pub max_inactivity_epochs: u64,
    pub min_grace_epochs: u64,
    pub max_grace_epochs: u64,
}

impl LegacyWindowRules {
    /// Practice network (`TestnetBeta` v1): 30 days to 5 years inactivity, 30 to 90 days live-veto grace.
    pub const PUBLIC: Self = Self {
        min_inactivity_epochs: 43_200,
        max_inactivity_epochs: 2_628_000,
        min_grace_epochs: 43_200,
        max_grace_epochs: 129_600,
    };
    /// Mainnet generational cold-storage horizon (`docs/LONG_TERM_SUSTAINABILITY.md` #19):
    /// 30 days to **25 years** (`13,140,000` epochs) inactivity, 30 to 180 days live-veto grace.
    pub const MAINNET_GENERATIONAL: Self = Self {
        min_inactivity_epochs: 43_200,
        max_inactivity_epochs: 13_140_000,
        min_grace_epochs: 43_200,
        max_grace_epochs: 259_200,
    };
    /// Local development network: short windows (from 2 epochs) so integration tests exercise full
    /// inactivity, live owner veto, and multi-recipient percentage sweeps in seconds.
    pub const LOCAL: Self = Self {
        min_inactivity_epochs: 2,
        max_inactivity_epochs: 2_628_000,
        min_grace_epochs: 2,
        max_grace_epochs: 129_600,
    };
}

/// How long a cancellable send may stay cancellable, and when it settles afterwards.
///
/// A cancellable send carries an absolute deadline signed by the sender. The sender may cancel
/// before the deadline, checked by the node that receives the cancel against its own clock. The
/// payment then settles by itself, on every node, `settle_grace_secs` after the deadline. The gap
/// absorbs clock differences between nodes and gossip delay, so a cancel accepted anywhere
/// reaches every node before any of them settles: cancel and settle never both happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelWindowRules {
    /// Shortest window a sender may choose, in seconds.
    pub min_secs: u64,
    /// Longest window a sender may choose, in seconds.
    pub max_secs: u64,
    /// Time from the cancel deadline to settlement, in seconds. It is also the clock difference
    /// a node tolerates when it checks a new send's deadline, and when it takes a cancel from a
    /// peer.
    pub settle_grace_secs: u64,
}

impl CancelWindowRules {
    /// Mainnet and the practice network: 10 minutes to 24 hours, settling 5 minutes after the
    /// deadline.
    pub const PUBLIC: Self = Self {
        min_secs: 600,
        max_secs: 86_400,
        settle_grace_secs: 300,
    };
    /// A local development network: windows of a few seconds, so tests can wait them out.
    pub const LOCAL: Self = Self {
        min_secs: 3,
        max_secs: 86_400,
        settle_grace_secs: 2,
    };
}

/// When a [`RuleEntry`] takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    /// The network's first entry, in force from epoch 0.
    Genesis,
    /// In force from `epoch`. Allowed only to fix a consensus bug (`docs/UPGRADES.md`), and for
    /// local test schedules.
    Fixed {
        epoch: EpochId,
        reason: &'static str,
    },
    /// Activates through miner signalling on `bit`: `>= 85%` of compute over `window_epochs`
    /// from `start_epoch`, then `grace_epochs` (`docs/UPGRADES.md` §3, Phase B).
    Signalled {
        bit: u8,
        start_epoch: EpochId,
        window_epochs: u64,
        grace_epochs: u64,
    },
}

/// Live tally state of a [`Activation::Signalled`] rule entry across Share-DAG epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalledDeploymentStatus {
    /// Before `start_epoch`, or no shares recorded yet.
    Pending {
        bit: u8,
        version: u16,
        start_epoch: EpochId,
        window_end_epoch: EpochId,
    },
    /// Inside `[start_epoch .. start_epoch + window_epochs)`.
    Signaling {
        bit: u8,
        version: u16,
        yes_weight: u128,
        total_weight: u128,
        window_end_epoch: EpochId,
    },
    /// Achieved `>= 85.00%` (`8,500 bps`) over its window; activates at `activates_at`.
    LockedIn {
        bit: u8,
        version: u16,
        achieved_bps: u64,
        activates_at: EpochId,
    },
    /// Window closed below `85.00%`; never takes effect.
    Failed {
        bit: u8,
        version: u16,
        achieved_bps: u64,
    },
}

/// One protocol version in a network's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleEntry {
    pub activation: Activation,
    pub rules: ProtocolRules,
}

/// Genesis rules shared by every network, before the per-network differences.
const V1_BASE: ProtocolRules = ProtocolRules {
    version: 1,
    min_base_fee_bits: MIN_BASE_FEE_BITS,
    max_committee_members: MAX_COMMITTEE_MEMBERS,
    min_cpu_zero_bits: 3,
    ponc_vm: PoncVmConfig::devnet_profile(),
    hybrid_accounts_only: false,
    polls_enabled: true,
    max_offline_allowance_bits: MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS,
    cancel_window: CancelWindowRules::PUBLIC,
    reward_bound_shares: true,
    legacy_window: LegacyWindowRules::PUBLIC,
    demo_fiat_mediator_enabled: true,
    recursive_zk_fold_enabled: true,
    dynamic_ponc_difficulty: false,
    max_zk_work_share_bps: 10_000,
    supply_floor_bps: 0,
    handle_expiry: HandleExpiryRules::OFF,
    stateless_guardian_keys: false,
    heir_claim_window_epochs: 0,
    pool_note_eras: false,
    seal_time_cap: false,
    key_rotation: KeyRotationRules::OFF,
    shielded_pool_deposits: true,
    records_release_handover: false,
    fast_pool_spends: false,
};

/// The supply floor Mainnet launches with and the practice network takes at
/// [`PRACTICE_SUPPLY_FLOOR_EPOCH`]: fees never burn supply below half of everything ever issued
/// (`docs/CONSENSUS_PONC.md` §5, proposed).
pub const SUPPLY_FLOOR_BPS: u16 = 5_000;

/// The epoch from which the practice network runs its rule version 2: its seals take the fee
/// burn and keep the supply floor, handles can be released and freed (`handle_expiry`),
/// stateless hybrid guardian keys are accepted (`stateless_guardian_keys`), a full pool note tree
/// starts a new era (`pool_note_eras`), seal times move by a floor and a cap (`seal_time_cap`),
/// unclaimed estate shares go to the heirs who claimed theirs (`heir_claim_window_epochs`), and
/// pool spends are confirmed by committee vote (`fast_pool_spends`).
/// Every practice node must run a release that knows it by then.
pub const PRACTICE_SUPPLY_FLOOR_EPOCH: EpochId = EpochId(1_000_000);

/// The offline allowance cap every network launches with: 100 XCR.
pub const MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS: u64 = 100 * BITS_PER_CREDIT;

static MAINNET_TABLE: &[RuleEntry] = &[RuleEntry {
    activation: Activation::Genesis,
    rules: ProtocolRules {
        min_cpu_zero_bits: 10,
        ponc_vm: PoncVmConfig::laptop_l3_profile(),
        hybrid_accounts_only: true,
        polls_enabled: false,
        legacy_window: LegacyWindowRules::MAINNET_GENERATIONAL,
        demo_fiat_mediator_enabled: false,
        recursive_zk_fold_enabled: false,
        dynamic_ponc_difficulty: true,
        max_zk_work_share_bps: 3_000,
        supply_floor_bps: SUPPLY_FLOOR_BPS,
        handle_expiry: HandleExpiryRules::FIVE_YEARS,
        stateless_guardian_keys: true,
        heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
        pool_note_eras: true,
        seal_time_cap: true,
        // Closed until an external audit of `xcr-stark` signs off; a signalled entry opens them.
        shielded_pool_deposits: false,
        records_release_handover: true,
        fast_pool_spends: true,
        ..V1_BASE
    },
}];

static TESTNET_TABLE: &[RuleEntry] = &[
    RuleEntry {
        activation: Activation::Genesis,
        rules: V1_BASE,
    },
    RuleEntry {
        activation: Activation::Fixed {
            epoch: PRACTICE_SUPPLY_FLOOR_EPOCH,
            reason: "practice network: fees burn at the seal, above a supply floor, handles can \
                     be released and freed, stateless guardian keys work, the pool rolls to new \
                     note-tree eras, seal times move by at most three epochs, unclaimed \
                     estate shares go to the heirs who claimed, and pool spends are confirmed \
                     by committee vote, as on Mainnet",
        },
        rules: ProtocolRules {
            version: 2,
            supply_floor_bps: SUPPLY_FLOOR_BPS,
            handle_expiry: HandleExpiryRules::FIVE_YEARS,
            stateless_guardian_keys: true,
            heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
            pool_note_eras: true,
            seal_time_cap: true,
            fast_pool_spends: true,
            ..V1_BASE
        },
    },
];

static DEVNET_TABLE: &[RuleEntry] = &[RuleEntry {
    activation: Activation::Genesis,
    rules: ProtocolRules {
        cancel_window: CancelWindowRules::LOCAL,
        legacy_window: LegacyWindowRules::LOCAL,
        handle_expiry: HandleExpiryRules::FIVE_YEARS,
        stateless_guardian_keys: true,
        heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
        pool_note_eras: true,
        records_release_handover: true,
        seal_time_cap: true,
        fast_pool_spends: true,
        ..V1_BASE
    },
}];

/// A network's rule table, answering which rules apply at an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSchedule {
    network: NetworkProfile,
    entries: Vec<RuleEntry>,
    /// Per-entry tally `(yes_weight, total_weight, locked_in_activates_at, closed_failed_bps)`
    /// indexed by rule `version`.
    tallies: std::collections::BTreeMap<u16, (u128, u128, Option<EpochId>, Option<u64>)>,
    /// Highest epoch already tallied into `tallies`, preventing double-counting on duplicate seals.
    last_tallied_epoch: Option<EpochId>,
}

/// One signalled deployment's tally, as the ledger stores it (`docs/UPGRADES.md` §3, §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalTallyRow {
    pub version: u16,
    pub yes_weight: u128,
    pub total_weight: u128,
    pub locked_at: Option<EpochId>,
    pub failed_bps: Option<u64>,
}

impl RuleSchedule {
    /// The rule table this release defines for `network`.
    pub fn for_network(network: NetworkProfile) -> Self {
        let table = match network {
            NetworkProfile::Mainnet => MAINNET_TABLE,
            NetworkProfile::TestnetBeta => TESTNET_TABLE,
            NetworkProfile::LocalDevnet => DEVNET_TABLE,
        };
        let schedule = Self {
            network,
            entries: table.to_vec(),
            tallies: std::collections::BTreeMap::new(),
            last_tallied_epoch: None,
        };
        debug_assert!(schedule.check().is_ok(), "{:?}", schedule.check());
        schedule
    }

    pub fn network(&self) -> NetworkProfile {
        self.network
    }

    pub fn entries(&self) -> &[RuleEntry] {
        &self.entries
    }

    /// Whether any entry this release knows accepts shielded-pool deposits
    /// ([`ProtocolRules::shielded_pool_deposits`]). `false` means deposits stay closed on this
    /// network at every epoch, so a wallet can say so before it proves anything.
    pub fn shielded_pool_deposits_scheduled(&self) -> bool {
        self.entries.iter().any(|e| e.rules.shielded_pool_deposits)
    }

    /// Adds a fixed-epoch entry that changes the latest rules with `change`, for multi-node
    /// upgrade tests on a local devnet or testnet. Refused on mainnet, and for an epoch not
    /// after every existing fixed activation.
    pub fn with_local_test_activation(
        mut self,
        epoch: EpochId,
        change: impl FnOnce(&mut ProtocolRules),
    ) -> Result<Self, &'static str> {
        if self.network == NetworkProfile::Mainnet {
            return Err("test activations are refused on mainnet");
        }
        let last = self.entries.last().expect("a schedule always has genesis");
        if let Some(prev) = last_fixed_epoch(&self.entries)
            && epoch <= prev
        {
            return Err("test activation epoch must come after every existing activation");
        }
        let mut rules = last.rules;
        rules.version = last.rules.version + 1;
        change(&mut rules);
        rules.version = last.rules.version + 1;
        self.entries.push(RuleEntry {
            activation: Activation::Fixed {
                epoch,
                reason: "local test activation",
            },
            rules,
        });
        self.check()?;
        Ok(self)
    }

    /// Adds a signalled test deployment (`bit < 24`) on a local devnet or testnet. Refused on
    /// mainnet (real mainnet deployments live in `MAINNET_TABLE`).
    pub fn with_local_test_signalled_activation(
        mut self,
        bit: u8,
        start_epoch: EpochId,
        window_epochs: u64,
        grace_epochs: u64,
        change: impl FnOnce(&mut ProtocolRules),
    ) -> Result<Self, &'static str> {
        if self.network == NetworkProfile::Mainnet {
            return Err("test activations are refused on mainnet");
        }
        if u32::from(bit) >= SIGNAL_VERSION_SHIFT || window_epochs == 0 {
            return Err("signal bit must be 0..23 and window_epochs >= 1");
        }
        let last = self.entries.last().expect("a schedule always has genesis");
        let mut rules = last.rules;
        rules.version = last.rules.version + 1;
        change(&mut rules);
        rules.version = last.rules.version + 1;
        self.entries.push(RuleEntry {
            activation: Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                grace_epochs,
            },
            rules,
        });
        self.check()?;
        Ok(self)
    }

    /// Returns the `u32` signal bitmask this release sets on PoNC compute shares mined in `epoch`:
    /// every known [`Activation::Signalled`] deployment whose signalling window covers `epoch`.
    pub fn active_signal_bits_at(&self, epoch: EpochId) -> u32 {
        let mut mask = 0u32;
        for entry in &self.entries[1..] {
            if let Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                ..
            } = entry.activation
                && u32::from(bit) < SIGNAL_VERSION_SHIFT
                && epoch >= start_epoch
                && epoch.0 < start_epoch.0.saturating_add(window_epochs)
            {
                mask |= 1u32 << bit;
            }
        }
        mask
    }

    /// The `signal_bits` this release puts on a share it mines in `epoch`: the deployment bits
    /// of [`Self::active_signal_bits_at`], with the highest protocol version this release knows
    /// ([`Self::max_known_version`], at most 255) in the top byte, so the tally can tell a miner
    /// left on an old release (`docs/LONG_TERM_SUSTAINABILITY.md` #11).
    pub fn share_signal_bits_at(&self, epoch: EpochId) -> u32 {
        let version = u32::from(self.max_known_version().min(255));
        self.active_signal_bits_at(epoch) | (version << SIGNAL_VERSION_SHIFT)
    }

    /// Whether this release's table has a signalled deployment. While it has none, no tally is
    /// kept and seals change no ledger state for signalling.
    pub fn has_signalled_deployment(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| matches!(entry.activation, Activation::Signalled { .. }))
    }

    /// The tally a node writes into its ledger after a seal, and reads back after a restart or
    /// a catch-up. Rows are in version order.
    pub fn signal_tally_snapshot(&self) -> (Option<EpochId>, Vec<SignalTallyRow>) {
        let rows = self
            .tallies
            .iter()
            .map(
                |(&version, &(yes_weight, total_weight, locked_at, failed_bps))| SignalTallyRow {
                    version,
                    yes_weight,
                    total_weight,
                    locked_at,
                    failed_bps,
                },
            )
            .collect();
        (self.last_tallied_epoch, rows)
    }

    /// Restores a tally written by [`Self::signal_tally_snapshot`]. Replaces whatever this
    /// schedule had counted.
    pub fn install_signal_tally(&mut self, last_epoch: Option<EpochId>, rows: &[SignalTallyRow]) {
        self.last_tallied_epoch = last_epoch;
        self.tallies.clear();
        for row in rows {
            self.tallies.insert(
                row.version,
                (
                    row.yes_weight,
                    row.total_weight,
                    row.locked_at,
                    row.failed_bps,
                ),
            );
        }
    }

    /// Tallies verified Share-DAG `(weight, signal_bits)` pairs from sealed `epoch` (`Phase B` of
    /// `docs/UPGRADES.md` §3). Idempotent per monotonically advancing `epoch`.
    ///
    /// A share whose miner runs a release more than
    /// [`DEFAULT_ZOMBIE_VERSION_LAG`](crate::governance::DEFAULT_ZOMBIE_VERSION_LAG) protocol
    /// versions behind the version in force counts with its weight halved for each further
    /// version ([`effective_governance_weight`](crate::governance::effective_governance_weight)),
    /// so compute left unattended on an old release cannot veto an upgrade for ever. Its
    /// rewards are untouched. A share that names no version counts in full.
    pub fn record_epoch_share_signals(
        &mut self,
        epoch: EpochId,
        share_weights_and_bits: &[(u64, u32)],
    ) {
        if self.last_tallied_epoch.is_some_and(|last| epoch <= last) {
            return;
        }
        self.last_tallied_epoch = Some(epoch);
        let active_version = self.rules_at(epoch).version;
        let share_weights_and_bits: Vec<(u64, u32)> = share_weights_and_bits
            .iter()
            .map(|&(weight, bits)| match signalled_protocol_version(bits) {
                0 => (weight, bits),
                version => (
                    crate::governance::effective_governance_weight(
                        weight,
                        version,
                        active_version,
                        crate::governance::DEFAULT_ZOMBIE_VERSION_LAG,
                    ),
                    bits,
                ),
            })
            .collect();
        let total_epoch_weight: u128 = share_weights_and_bits
            .iter()
            .map(|(w, _)| u128::from(*w))
            .sum();

        for entry in &self.entries[1..] {
            let Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                grace_epochs,
            } = entry.activation
            else {
                continue;
            };
            if u32::from(bit) >= SIGNAL_VERSION_SHIFT || epoch < start_epoch {
                continue;
            }
            let end_epoch = start_epoch.0.saturating_add(window_epochs);
            let slot = self
                .tallies
                .entry(entry.rules.version)
                .or_insert((0, 0, None, None));
            if slot.2.is_some() || slot.3.is_some() {
                continue;
            }
            if epoch >= start_epoch && epoch.0 < end_epoch {
                let mask = 1u32 << bit;
                let yes_epoch: u128 = share_weights_and_bits
                    .iter()
                    .filter(|(_, bits)| (*bits & mask) != 0)
                    .map(|(w, _)| u128::from(*w))
                    .sum();
                slot.0 = slot.0.saturating_add(yes_epoch);
                slot.1 = slot.1.saturating_add(total_epoch_weight);
            }
            if epoch.0.saturating_add(1) >= end_epoch && epoch >= start_epoch {
                let bps = (slot.0 * 10_000).checked_div(slot.1).unwrap_or(0) as u64;
                if slot.1 > 0 && bps >= crate::governance::SUPERMAJORITY_COMPUTE_BPS {
                    slot.2 = Some(EpochId(end_epoch.saturating_add(grace_epochs)));
                } else {
                    slot.3 = Some(bps);
                }
            }
        }
    }

    /// Reports the status of every [`Activation::Signalled`] deployment in this schedule.
    pub fn signalled_statuses(&self, current_epoch: EpochId) -> Vec<SignalledDeploymentStatus> {
        let mut out = Vec::new();
        for entry in &self.entries[1..] {
            let Activation::Signalled {
                bit,
                start_epoch,
                window_epochs,
                ..
            } = entry.activation
            else {
                continue;
            };
            let end_epoch = EpochId(start_epoch.0.saturating_add(window_epochs));
            let (yes, total, locked, failed) = self
                .tallies
                .get(&entry.rules.version)
                .copied()
                .unwrap_or((0, 0, None, None));
            if let Some(activates_at) = locked {
                let achieved_bps = (yes * 10_000).checked_div(total).unwrap_or(10_000) as u64;
                out.push(SignalledDeploymentStatus::LockedIn {
                    bit,
                    version: entry.rules.version,
                    achieved_bps,
                    activates_at,
                });
            } else if let Some(achieved_bps) = failed {
                out.push(SignalledDeploymentStatus::Failed {
                    bit,
                    version: entry.rules.version,
                    achieved_bps,
                });
            } else if current_epoch >= start_epoch && current_epoch < end_epoch && total > 0 {
                out.push(SignalledDeploymentStatus::Signaling {
                    bit,
                    version: entry.rules.version,
                    yes_weight: yes,
                    total_weight: total,
                    window_end_epoch: end_epoch,
                });
            } else {
                out.push(SignalledDeploymentStatus::Pending {
                    bit,
                    version: entry.rules.version,
                    start_epoch,
                    window_end_epoch: end_epoch,
                });
            }
        }
        out
    }

    /// The rules in force at `epoch`: the latest entry whose fixed or locked-in signalled
    /// activation has happened by then.
    pub fn rules_at(&self, epoch: EpochId) -> &ProtocolRules {
        let mut current = &self.entries[0].rules;
        for entry in &self.entries[1..] {
            match entry.activation {
                Activation::Fixed { epoch: at, .. } if epoch >= at => current = &entry.rules,
                Activation::Signalled { .. } => {
                    if let Some((_, _, Some(at), _)) = self.tallies.get(&entry.rules.version)
                        && epoch >= *at
                    {
                        current = &entry.rules;
                    }
                }
                _ => {}
            }
        }
        current
    }

    /// Fixed or locked-in signalled activations still ahead of `epoch`, as `(version, activation epoch)`.
    pub fn upcoming(&self, epoch: EpochId) -> Vec<(u16, EpochId)> {
        self.entries
            .iter()
            .filter_map(|e| match e.activation {
                Activation::Fixed { epoch: at, .. } if at > epoch => Some((e.rules.version, at)),
                Activation::Signalled { .. } => {
                    let (_, _, Some(at), _) = self.tallies.get(&e.rules.version).copied()? else {
                        return None;
                    };
                    (at > epoch).then_some((e.rules.version, at))
                }
                _ => None,
            })
            .collect()
    }

    /// The highest protocol version this release knows for its network, active or not.
    pub fn max_known_version(&self) -> u16 {
        self.entries.last().map_or(1, |e| e.rules.version)
    }

    /// The largest committee any entry allows, for bounding decoded committee lists.
    pub fn max_committee_bound(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.rules.max_committee_members)
            .max()
            .unwrap_or(MAX_COMMITTEE_MEMBERS)
    }

    /// Checks the table's shape: genesis first and only first, versions `1, 2, 3, ...`, and
    /// fixed activation epochs strictly increasing.
    pub fn check(&self) -> Result<(), &'static str> {
        let Some(first) = self.entries.first() else {
            return Err("rule table is empty");
        };
        if first.activation != Activation::Genesis || first.rules.version != 1 {
            return Err("rule table must start with a version-1 genesis entry");
        }
        if self.entries.iter().any(|e| {
            e.rules.max_committee_members == 0
                || e.rules.max_committee_members > COMMITTEE_DECODE_BOUND
        }) {
            return Err("committee cap must be between 1 and COMMITTEE_DECODE_BOUND");
        }
        if self.entries.iter().any(|e| {
            let w = e.rules.cancel_window;
            w.min_secs == 0 || w.min_secs > w.max_secs || w.settle_grace_secs == 0
        }) {
            return Err("cancel windows need 0 < min <= max and a non-zero settle grace");
        }
        if self.entries.iter().any(|e| {
            let l = e.rules.legacy_window;
            l.min_inactivity_epochs == 0
                || l.min_inactivity_epochs > l.max_inactivity_epochs
                || l.min_grace_epochs == 0
                || l.min_grace_epochs > l.max_grace_epochs
        }) {
            return Err("legacy windows need 0 < min <= max for both inactivity and grace");
        }
        if self
            .entries
            .iter()
            .any(|e| e.rules.max_zk_work_share_bps > 10_000)
        {
            return Err("max_zk_work_share_bps must be at most 10_000");
        }
        if self
            .entries
            .iter()
            .any(|e| e.rules.supply_floor_bps > 10_000)
        {
            return Err("supply_floor_bps must be at most 10_000");
        }
        if self.entries.iter().any(|e| {
            let h = e.rules.handle_expiry;
            h.is_on() && h.grace_epochs == 0
        }) {
            return Err("handle expiry needs a grace period");
        }
        let mut prev_fixed: Option<EpochId> = None;
        for (i, entry) in self.entries.iter().enumerate().skip(1) {
            if entry.rules.version as usize != i + 1 {
                return Err("rule versions must count up by one from genesis");
            }
            match entry.activation {
                Activation::Genesis => return Err("only the first entry may be genesis"),
                Activation::Fixed { epoch, .. } => {
                    if prev_fixed.is_some_and(|p| epoch <= p) {
                        return Err("fixed activation epochs must strictly increase");
                    }
                    prev_fixed = Some(epoch);
                }
                Activation::Signalled {
                    bit, window_epochs, ..
                } => {
                    if u32::from(bit) >= SIGNAL_VERSION_SHIFT {
                        return Err(
                            "signal bit must be less than 24 (the top byte is the version)",
                        );
                    }
                    if window_epochs == 0 {
                        return Err("a signalling window must be at least one epoch");
                    }
                }
            }
        }
        Ok(())
    }
}

fn last_fixed_epoch(entries: &[RuleEntry]) -> Option<EpochId> {
    entries.iter().rev().find_map(|e| match e.activation {
        Activation::Fixed { epoch, .. } => Some(epoch),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [NetworkProfile; 3] = [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ];

    #[test]
    fn every_network_table_is_well_formed() {
        for net in ALL {
            assert_eq!(RuleSchedule::for_network(net).check(), Ok(()), "{net:?}");
        }
    }

    /// Guards against a release changing genesis rules by accident: version 1 must stay what the
    /// network launched with. A deliberate change is a new entry, never an edit to this one.
    #[test]
    fn genesis_rules_match_launch_values() {
        let main = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(0));
        assert_eq!(
            main,
            ProtocolRules {
                version: 1,
                min_base_fee_bits: 10,
                max_committee_members: 21,
                min_cpu_zero_bits: 10,
                ponc_vm: PoncVmConfig::laptop_l3_profile(),
                hybrid_accounts_only: true,
                polls_enabled: false,
                // Added before genesis with offline allowances (`docs/OFFLINE.md`): 100 XCR.
                max_offline_allowance_bits: 100_000_000,
                cancel_window: CancelWindowRules {
                    min_secs: 600,
                    max_secs: 86_400,
                    settle_grace_secs: 300,
                },
                reward_bound_shares: true,
                legacy_window: LegacyWindowRules::MAINNET_GENERATIONAL,
                demo_fiat_mediator_enabled: false,
                recursive_zk_fold_enabled: false,
                dynamic_ponc_difficulty: true,
                max_zk_work_share_bps: 3_000,
                // Added before genesis with the supply floor (`docs/CONSENSUS_PONC.md` §5).
                supply_floor_bps: 5_000,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #9).
                handle_expiry: HandleExpiryRules::FIVE_YEARS,
                stateless_guardian_keys: true,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #19): two years.
                heir_claim_window_epochs: 1_051_200,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #17).
                pool_note_eras: true,
                // Added before genesis (`docs/LONG_TERM_SUSTAINABILITY.md` #10).
                seal_time_cap: true,
                // Built before genesis and dormant: on only through a signalled upgrade
                // (`docs/KEY_ROTATION_PLAN.md`).
                key_rotation: KeyRotationRules::OFF,
                // Added before genesis: deposits open after the external audit of `xcr-stark`.
                shielded_pool_deposits: false,
                // Added before genesis by Sam's decision of 2026-12-04 (`docs/UPGRADES.md` §11).
                records_release_handover: true,
                // Added before genesis with private payments (`docs/CONSENSUS_PONC.md` §4.3.1).
                fast_pool_spends: true,
            }
        );
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            let r = *RuleSchedule::for_network(net).rules_at(EpochId(0));
            let cancel_window = if net == NetworkProfile::LocalDevnet {
                CancelWindowRules::LOCAL
            } else {
                CancelWindowRules::PUBLIC
            };
            let legacy_window = if net == NetworkProfile::LocalDevnet {
                LegacyWindowRules::LOCAL
            } else {
                LegacyWindowRules::PUBLIC
            };
            // The practice network launched without handle expiry; it arrives with its second
            // entry. A local devnet has no history to keep.
            let handle_expiry = if net == NetworkProfile::LocalDevnet {
                HandleExpiryRules::FIVE_YEARS
            } else {
                HandleExpiryRules::OFF
            };
            assert_eq!(
                r,
                ProtocolRules {
                    min_cpu_zero_bits: 3,
                    ponc_vm: PoncVmConfig::devnet_profile(),
                    hybrid_accounts_only: false,
                    polls_enabled: true,
                    cancel_window,
                    legacy_window,
                    demo_fiat_mediator_enabled: true,
                    recursive_zk_fold_enabled: true,
                    dynamic_ponc_difficulty: false,
                    max_zk_work_share_bps: 10_000,
                    supply_floor_bps: 0,
                    handle_expiry,
                    stateless_guardian_keys: net == NetworkProfile::LocalDevnet,
                    heir_claim_window_epochs: if net == NetworkProfile::LocalDevnet {
                        HEIR_CLAIM_WINDOW_EPOCHS
                    } else {
                        0
                    },
                    pool_note_eras: net == NetworkProfile::LocalDevnet,
                    seal_time_cap: net == NetworkProfile::LocalDevnet,
                    // The practice network and local devnets keep the pool open, so it stays
                    // exercised before Mainnet opens it.
                    shielded_pool_deposits: true,
                    records_release_handover: net == NetworkProfile::LocalDevnet,
                    // A development network has private payments from genesis; the practice
                    // network takes them in its version 2.
                    fast_pool_spends: net == NetworkProfile::LocalDevnet,
                    ..main
                }
            );
        }
    }

    /// The practice network gains handle release and expiry with its second entry, and keeps
    /// them off before it.
    #[test]
    fn the_practice_network_gets_handle_expiry_with_its_second_entry() {
        let s = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let before = *s.rules_at(EpochId(PRACTICE_SUPPLY_FLOOR_EPOCH.0 - 1));
        let after = *s.rules_at(PRACTICE_SUPPLY_FLOOR_EPOCH);
        assert_eq!((before.version, after.version), (1, 2));
        assert!(!before.handle_expiry.is_on());
        assert_eq!(after.handle_expiry, HandleExpiryRules::FIVE_YEARS);
        assert!(!before.stateless_guardian_keys && after.stateless_guardian_keys);
        assert_eq!(
            (
                before.heir_claim_window_epochs,
                after.heir_claim_window_epochs
            ),
            (0, HEIR_CLAIM_WINDOW_EPOCHS)
        );
        assert!(!before.pool_note_eras && after.pool_note_eras);
        assert!(!before.seal_time_cap && after.seal_time_cap);
    }

    /// Proves CLAIM-PRIV-04: shielded-pool deposits are closed on Mainnet at genesis and in
    /// every entry this release defines for it, and open on the practice network and local devnets. A later entry is
    /// what opens them.
    #[test]
    fn shielded_pool_deposits_are_closed_on_mainnet_until_a_later_entry_opens_them() {
        let main = RuleSchedule::for_network(NetworkProfile::Mainnet);
        assert!(!main.rules_at(EpochId(0)).shielded_pool_deposits);
        assert!(!main.rules_at(EpochId(u64::MAX)).shielded_pool_deposits);
        assert!(!main.shielded_pool_deposits_scheduled());
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            let s = RuleSchedule::for_network(net);
            assert!(s.shielded_pool_deposits_scheduled());
            for e in s.entries() {
                assert!(
                    e.rules.shielded_pool_deposits,
                    "{net:?} v{}",
                    e.rules.version
                );
            }
        }
        // A network that starts closed opens from the epoch its later entry takes effect.
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(10), |r| r.shielded_pool_deposits = false)
            .unwrap()
            .with_local_test_activation(EpochId(20), |r| r.shielded_pool_deposits = true)
            .unwrap();
        assert!(!s.rules_at(EpochId(19)).shielded_pool_deposits);
        assert!(s.rules_at(EpochId(20)).shielded_pool_deposits);
    }

    /// The practice network is live, so private payments reach it as a new entry at a future
    /// epoch, never by changing the rules it started with.
    #[test]
    fn the_practice_network_takes_private_payments_at_a_future_epoch() {
        let s = RuleSchedule::for_network(NetworkProfile::TestnetBeta);
        let before = s.rules_at(EpochId(PRACTICE_SUPPLY_FLOOR_EPOCH.0 - 1));
        assert!(!before.fast_pool_spends);
        assert_eq!(before.version, 1);
        let after = s.rules_at(PRACTICE_SUPPLY_FLOOR_EPOCH);
        assert!(after.fast_pool_spends);
        assert_eq!(
            *after,
            ProtocolRules {
                version: 2,
                supply_floor_bps: SUPPLY_FLOOR_BPS,
                handle_expiry: HandleExpiryRules::FIVE_YEARS,
                stateless_guardian_keys: true,
                heir_claim_window_epochs: HEIR_CLAIM_WINDOW_EPOCHS,
                pool_note_eras: true,
                seal_time_cap: true,
                fast_pool_spends: true,
                ..*before
            }
        );
    }

    #[test]
    fn fixed_activation_applies_from_its_epoch_onwards() {
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(100), |r| r.min_base_fee_bits = 500)
            .unwrap()
            .with_local_test_activation(EpochId(200), |r| r.max_committee_members = 15)
            .unwrap();
        assert_eq!(s.rules_at(EpochId(0)).version, 1);
        assert_eq!(s.rules_at(EpochId(99)).min_base_fee_bits, 10);
        let at100 = s.rules_at(EpochId(100));
        assert_eq!((at100.version, at100.min_base_fee_bits), (2, 500));
        assert_eq!(s.rules_at(EpochId(199)).max_committee_members, 21);
        let at200 = s.rules_at(EpochId(200));
        assert_eq!(
            (
                at200.version,
                at200.min_base_fee_bits,
                at200.max_committee_members
            ),
            (3, 500, 15)
        );
        assert_eq!(
            s.upcoming(EpochId(50)),
            vec![(2, EpochId(100)), (3, EpochId(200))]
        );
        assert_eq!(s.upcoming(EpochId(100)), vec![(3, EpochId(200))]);
        assert!(s.upcoming(EpochId(200)).is_empty());
        assert_eq!(s.max_known_version(), 3);
    }

    #[test]
    fn test_activations_are_refused_on_mainnet_and_out_of_order() {
        assert!(
            RuleSchedule::for_network(NetworkProfile::Mainnet)
                .with_local_test_activation(EpochId(10), |_| {})
                .is_err()
        );
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(10), |_| {})
            .unwrap();
        assert!(
            s.clone()
                .with_local_test_activation(EpochId(10), |_| {})
                .is_err()
        );
        assert!(s.with_local_test_activation(EpochId(9), |_| {}).is_err());
    }

    #[test]
    fn a_test_change_cannot_forge_the_version() {
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(5), |r| r.version = 40)
            .unwrap();
        assert_eq!(s.rules_at(EpochId(5)).version, 2);
    }

    #[test]
    fn signalled_entries_stay_pending() {
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut rules = *s.rules_at(EpochId(0));
        rules.version = 2;
        rules.min_base_fee_bits = 999;
        s.entries.push(RuleEntry {
            activation: Activation::Signalled {
                bit: 0,
                start_epoch: EpochId(1),
                window_epochs: 10,
                grace_epochs: 10,
            },
            rules,
        });
        assert_eq!(s.check(), Ok(()));
        assert_eq!(s.rules_at(EpochId(1_000_000)).version, 1);
        assert!(s.upcoming(EpochId(0)).is_empty());
        assert_eq!(s.max_known_version(), 2);
    }

    #[test]
    fn phase_b_signalled_deployment_locks_in_at_85_percent_and_activates_after_grace() {
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(3, EpochId(5), 4, 3, |r| {
                r.min_base_fee_bits = 777;
            })
            .unwrap();
        assert_eq!(s.active_signal_bits_at(EpochId(4)), 0);
        assert_eq!(s.active_signal_bits_at(EpochId(5)), 1 << 3);
        assert_eq!(s.active_signal_bits_at(EpochId(8)), 1 << 3);
        assert_eq!(s.active_signal_bits_at(EpochId(9)), 0);

        // Epochs 5..=8 (`4` epochs): 90% of Share-DAG weight sets bit 3 (`>= 85%`):
        for ep in 5..=8 {
            s.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 3), (100, 0)]);
        }
        // Locked in at end of epoch 8 (`end_epoch = 9`), activating at `9 + 3 = 12`:
        assert_eq!(s.upcoming(EpochId(9)), vec![(2, EpochId(12))]);
        assert_eq!(s.rules_at(EpochId(11)).version, 1);
        assert_eq!(s.rules_at(EpochId(12)).version, 2);
        assert_eq!(s.rules_at(EpochId(12)).min_base_fee_bits, 777);

        // A restart in the middle of the window keeps what was counted and does not count it again.
        let (last, rows) = s.signal_tally_snapshot();
        assert_eq!(last, Some(EpochId(8)));
        let mut restarted = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(3, EpochId(5), 4, 3, |r| {
                r.min_base_fee_bits = 777;
            })
            .unwrap();
        let (mid_last, mid_rows) = {
            let mut mid = restarted.clone();
            for ep in 5..=6 {
                mid.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 3), (100, 0)]);
            }
            mid.signal_tally_snapshot()
        };
        restarted.install_signal_tally(mid_last, &mid_rows);
        for ep in 5..=8 {
            restarted.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 3), (100, 0)]);
        }
        assert_eq!(restarted.signal_tally_snapshot(), (last, rows));
        assert_eq!(restarted.rules_at(EpochId(12)).min_base_fee_bits, 777);

        // Below 85% (`80%`) fails and never activates:
        let mut failed = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(2, EpochId(1), 2, 2, |r| {
                r.min_base_fee_bits = 888;
            })
            .unwrap();
        failed.record_epoch_share_signals(EpochId(1), &[(800, 1 << 2), (200, 0)]);
        failed.record_epoch_share_signals(EpochId(2), &[(800, 1 << 2), (200, 0)]);
        assert!(failed.upcoming(EpochId(3)).is_empty());
        assert_eq!(failed.rules_at(EpochId(100)).version, 1);
    }

    /// Proves CLAIM-SAFE-04b: key rotation is built but dormant: every entry of every network's
    /// table has it off, and it switches on only through a signalled deployment that reaches 85% of
    /// compute.
    #[test]
    fn key_rotation_is_off_everywhere_until_a_signalled_deployment_activates_it() {
        for net in ALL {
            let s = RuleSchedule::for_network(net);
            for entry in s.entries() {
                assert_eq!(entry.rules.key_rotation, KeyRotationRules::OFF, "{net:?}");
            }
        }
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(7, EpochId(10), 4, 2, |r| {
                r.key_rotation = KeyRotationRules::DEPLOYMENT;
            })
            .unwrap();
        for ep in 10..=13 {
            s.record_epoch_share_signals(EpochId(ep), &[(900, 1 << 7), (100, 0)]);
        }
        assert!(!s.rules_at(EpochId(15)).key_rotation.enabled);
        assert!(s.rules_at(EpochId(16)).key_rotation.enabled);
        assert!(!s.rules_at(EpochId(16)).key_rotation.escape_signed_only);
        let mut failed = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(7, EpochId(10), 4, 2, |r| {
                r.key_rotation = KeyRotationRules::DEPLOYMENT;
            })
            .unwrap();
        for ep in 10..=13 {
            failed.record_epoch_share_signals(EpochId(ep), &[(800, 1 << 7), (200, 0)]);
        }
        assert!(!failed.rules_at(EpochId(1_000)).key_rotation.enabled);
        assert_eq!(
            KeyRotationRules::ESCAPE_SIGNED_ONLY,
            KeyRotationRules {
                escape_signed_only: true,
                ..KeyRotationRules::DEPLOYMENT
            }
        );
    }

    #[test]
    fn shares_carry_the_release_version_in_the_top_signal_byte() {
        let s = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_signalled_activation(3, EpochId(5), 4, 3, |_| {})
            .unwrap();
        assert_eq!(
            s.share_signal_bits_at(EpochId(4)),
            2 << SIGNAL_VERSION_SHIFT
        );
        assert_eq!(
            s.share_signal_bits_at(EpochId(5)),
            (2 << SIGNAL_VERSION_SHIFT) | 1 << 3
        );
        assert_eq!(
            signalled_protocol_version(s.share_signal_bits_at(EpochId(5))),
            2
        );
        // The top byte is not a deployment bit.
        let devnet = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        assert!(
            devnet
                .with_local_test_signalled_activation(24, EpochId(5), 4, 3, |_| {})
                .is_err()
        );
    }

    #[test]
    fn malformed_tables_are_rejected() {
        let mut s = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut rules = *s.rules_at(EpochId(0));
        rules.version = 3;
        s.entries.push(RuleEntry {
            activation: Activation::Fixed {
                epoch: EpochId(1),
                reason: "skips a version",
            },
            rules,
        });
        assert!(s.check().is_err());
        let mut g = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let mut rules = *g.rules_at(EpochId(0));
        rules.version = 2;
        g.entries.push(RuleEntry {
            activation: Activation::Genesis,
            rules,
        });
        assert!(g.check().is_err());
    }
}
