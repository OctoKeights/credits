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
    /// from `start_epoch`, then `grace_epochs`. Until the signalling tally ships (Phase B of
    /// `docs/UPGRADES.md`) such an entry stays pending and never applies.
    Signalled {
        bit: u8,
        start_epoch: EpochId,
        window_epochs: u64,
        grace_epochs: u64,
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
};

/// The offline allowance cap every network launches with: 100 XCR.
pub const MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS: u64 = 100 * BITS_PER_CREDIT;

static MAINNET_TABLE: &[RuleEntry] = &[RuleEntry {
    activation: Activation::Genesis,
    rules: ProtocolRules {
        hybrid_accounts_only: true,
        polls_enabled: false,
        ..V1_BASE
    },
}];

static TESTNET_TABLE: &[RuleEntry] = &[RuleEntry {
    activation: Activation::Genesis,
    rules: V1_BASE,
}];

static DEVNET_TABLE: &[RuleEntry] = &[RuleEntry {
    activation: Activation::Genesis,
    rules: ProtocolRules {
        cancel_window: CancelWindowRules::LOCAL,
        ..V1_BASE
    },
}];

/// A network's rule table, answering which rules apply at an epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSchedule {
    network: NetworkProfile,
    entries: Vec<RuleEntry>,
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

    /// The rules in force at `epoch`: the latest entry whose activation has happened by then.
    /// Signalled entries never apply yet (see [`Activation::Signalled`]).
    pub fn rules_at(&self, epoch: EpochId) -> &ProtocolRules {
        let mut current = &self.entries[0].rules;
        for entry in &self.entries[1..] {
            match entry.activation {
                Activation::Fixed { epoch: at, .. } if epoch >= at => current = &entry.rules,
                _ => {}
            }
        }
        current
    }

    /// Fixed activations still ahead of `epoch`, as `(version, activation epoch)`.
    pub fn upcoming(&self, epoch: EpochId) -> Vec<(u16, EpochId)> {
        self.entries
            .iter()
            .filter_map(|e| match e.activation {
                Activation::Fixed { epoch: at, .. } if at > epoch => Some((e.rules.version, at)),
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
                Activation::Signalled { window_epochs, .. } => {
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
                min_cpu_zero_bits: 3,
                ponc_vm: PoncVmConfig::devnet_profile(),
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
            }
        );
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::LocalDevnet] {
            let r = *RuleSchedule::for_network(net).rules_at(EpochId(0));
            let cancel_window = if net == NetworkProfile::LocalDevnet {
                CancelWindowRules::LOCAL
            } else {
                CancelWindowRules::PUBLIC
            };
            assert_eq!(
                r,
                ProtocolRules {
                    hybrid_accounts_only: false,
                    polls_enabled: true,
                    cancel_window,
                    ..main
                }
            );
        }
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
        let s = RuleSchedule::for_network(NetworkProfile::TestnetBeta)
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
