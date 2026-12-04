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

//! **The money-rule report** a node compares before it installs a release
//! (`docs/UPGRADES.md` §12 item 1).
//!
//! A release answers a random challenge with [`money_report`]: the emission it computes for
//! 4,096 epochs, how it splits fees drawn from the challenge, whether its money guard
//! ([`crate::money`]) refuses settlements built to break the money rules, and every entry of its
//! rule tables, field by field. The running node computes its own report for the same challenge
//! and compares ([`check_successor_report`]): the release must answer every line exactly as the
//! running node does, may only add rule entries after the existing ones, and may not schedule a
//! fixed-epoch entry sooner than a day after the node first saw it.
//!
//! The report is plain text, one fact per line, so a node can compare a release of any later
//! version: lines it does not know are ignored, lines it knows must be there and agree.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use xcr_consensus::{
    Activation, CancelWindowRules, HandleExpiryRules, KeyRotationRules, LegacyWindowRules,
    NetworkProfile, ProtocolRules, RuleEntry, RuleSchedule,
};
use xcr_crypto::domain_hash;
use xcr_types::{Amount, EpochId, FeeSplit, Hash32};

use crate::money::{
    HALVING_EPOCHS, IssuedBefore, check_settlement_mint, epoch_emission, issuance_cap,
};

/// First line of every report.
pub const REPORT_MAGIC: &str = "XCR_MONEY_CONSTITUTION_V1";
/// Epochs whose emission a report states.
pub const EMISSION_PROBES: usize = 4_096;
/// Fee splits a report states for each split rule.
pub const FEE_PROBES: usize = 64;
/// The years of halving boundaries every report covers.
pub const EMISSION_YEARS: u64 = 1_000;
/// A fixed-epoch entry may activate no sooner than this many epochs after a node first sees the
/// release that adds it (one day).
pub const FIXED_ENTRY_NOTICE_EPOCHS: u64 = 1_440;

/// The networks every report covers, with the names its lines use.
pub const NETWORKS: [(NetworkProfile, &str); 3] = [
    (NetworkProfile::Mainnet, "mainnet"),
    (NetworkProfile::TestnetBeta, "testnet"),
    (NetworkProfile::LocalDevnet, "devnet"),
];

fn network_name(network: NetworkProfile) -> &'static str {
    NETWORKS
        .iter()
        .find(|(n, _)| *n == network)
        .map_or("unknown", |(_, name)| name)
}

/// The `i`-th 64-bit number drawn from `challenge` for `what`.
fn draw(challenge: &Hash32, what: &str, i: u64) -> u64 {
    let h = domain_hash(
        "XCR.UPGRADE.CONSTITUTION.DRAW.V1",
        &[challenge.as_bytes(), what.as_bytes(), &i.to_le_bytes()],
    );
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap_or([0; 8]))
}

/// The epochs whose emission a report states: epoch 0, both sides of every halving boundary
/// over [`EMISSION_YEARS`] years, the last epoch there is, and the rest drawn from `challenge`.
pub fn emission_probe_epochs(challenge: &Hash32) -> Vec<u64> {
    let mut epochs = BTreeSet::new();
    epochs.insert(0);
    epochs.insert(u64::MAX);
    for year in 1..=EMISSION_YEARS {
        epochs.insert(year * HALVING_EPOCHS - 1);
        epochs.insert(year * HALVING_EPOCHS);
    }
    let span = EMISSION_YEARS * HALVING_EPOCHS;
    let mut i = 0;
    while epochs.len() < EMISSION_PROBES {
        let r = draw(challenge, "emission", i);
        // Mostly within the thousand years, sometimes anywhere at all.
        epochs.insert(if i % 8 == 7 { r } else { r % span });
        i += 1;
    }
    epochs.into_iter().collect()
}

/// Every field of `rules`, as `name=value`. Destructured in full, so a field added to
/// [`ProtocolRules`] does not build until the report states it.
fn rules_fields(rules: &ProtocolRules) -> Vec<(&'static str, String)> {
    let ProtocolRules {
        version,
        min_base_fee_bits,
        max_committee_members,
        min_cpu_zero_bits,
        ponc_vm,
        hybrid_accounts_only,
        polls_enabled,
        max_offline_allowance_bits,
        cancel_window,
        reward_bound_shares,
        legacy_window,
        demo_fiat_mediator_enabled,
        recursive_zk_fold_enabled,
        dynamic_ponc_difficulty,
        max_zk_work_share_bps,
        supply_floor_bps,
        handle_expiry,
        stateless_guardian_keys,
        heir_claim_window_epochs,
        pool_note_eras,
        shielded_pool_deposits,
        key_rotation,
        records_release_handover,
        seal_time_cap,
        fast_pool_spends,
    } = rules;
    let CancelWindowRules {
        min_secs,
        max_secs,
        settle_grace_secs,
    } = cancel_window;
    let LegacyWindowRules {
        min_inactivity_epochs,
        max_inactivity_epochs,
        min_grace_epochs,
        max_grace_epochs,
    } = legacy_window;
    let HandleExpiryRules {
        dormancy_epochs,
        grace_epochs,
    } = handle_expiry;
    let KeyRotationRules {
        enabled,
        escape_signed_only,
        max_future_epochs,
        max_age_epochs,
    } = key_rotation;
    vec![
        ("version", version.to_string()),
        ("min_base_fee_bits", min_base_fee_bits.to_string()),
        ("max_committee_members", max_committee_members.to_string()),
        ("min_cpu_zero_bits", min_cpu_zero_bits.to_string()),
        ("ponc_vm", format!("{ponc_vm:?}")),
        ("hybrid_accounts_only", hybrid_accounts_only.to_string()),
        ("polls_enabled", polls_enabled.to_string()),
        (
            "max_offline_allowance_bits",
            max_offline_allowance_bits.to_string(),
        ),
        ("cancel_window.min_secs", min_secs.to_string()),
        ("cancel_window.max_secs", max_secs.to_string()),
        (
            "cancel_window.settle_grace_secs",
            settle_grace_secs.to_string(),
        ),
        ("reward_bound_shares", reward_bound_shares.to_string()),
        (
            "legacy_window.min_inactivity_epochs",
            min_inactivity_epochs.to_string(),
        ),
        (
            "legacy_window.max_inactivity_epochs",
            max_inactivity_epochs.to_string(),
        ),
        (
            "legacy_window.min_grace_epochs",
            min_grace_epochs.to_string(),
        ),
        (
            "legacy_window.max_grace_epochs",
            max_grace_epochs.to_string(),
        ),
        (
            "demo_fiat_mediator_enabled",
            demo_fiat_mediator_enabled.to_string(),
        ),
        (
            "recursive_zk_fold_enabled",
            recursive_zk_fold_enabled.to_string(),
        ),
        (
            "dynamic_ponc_difficulty",
            dynamic_ponc_difficulty.to_string(),
        ),
        ("max_zk_work_share_bps", max_zk_work_share_bps.to_string()),
        ("supply_floor_bps", supply_floor_bps.to_string()),
        ("handle_expiry.dormancy_epochs", dormancy_epochs.to_string()),
        ("handle_expiry.grace_epochs", grace_epochs.to_string()),
        (
            "stateless_guardian_keys",
            stateless_guardian_keys.to_string(),
        ),
        (
            "heir_claim_window_epochs",
            heir_claim_window_epochs.to_string(),
        ),
        ("pool_note_eras", pool_note_eras.to_string()),
        ("shielded_pool_deposits", shielded_pool_deposits.to_string()),
        (
            "records_release_handover",
            records_release_handover.to_string(),
        ),
        ("seal_time_cap", seal_time_cap.to_string()),
        ("fast_pool_spends", fast_pool_spends.to_string()),
        ("key_rotation.enabled", enabled.to_string()),
        (
            "key_rotation.escape_signed_only",
            escape_signed_only.to_string(),
        ),
        (
            "key_rotation.max_future_epochs",
            max_future_epochs.to_string(),
        ),
        ("key_rotation.max_age_epochs", max_age_epochs.to_string()),
    ]
}

fn activation_fields(activation: &Activation) -> Vec<(&'static str, String)> {
    match activation {
        Activation::Genesis => vec![("activation.kind", "genesis".to_owned())],
        Activation::Fixed { epoch, reason } => vec![
            ("activation.kind", "fixed".to_owned()),
            ("activation.epoch", epoch.0.to_string()),
            ("activation.reason", (*reason).to_owned()),
        ],
        Activation::Signalled {
            bit,
            start_epoch,
            window_epochs,
            grace_epochs,
        } => vec![
            ("activation.kind", "signalled".to_owned()),
            ("activation.bit", bit.to_string()),
            ("activation.start_epoch", start_epoch.0.to_string()),
            ("activation.window_epochs", window_epochs.to_string()),
            ("activation.grace_epochs", grace_epochs.to_string()),
        ],
    }
}

/// Every entry of every network's rule table, one field per line:
/// `rule <network> <index> <field>=<value>`.
pub fn rule_table_lines() -> Vec<String> {
    let mut out = Vec::new();
    for (network, name) in NETWORKS {
        let schedule = RuleSchedule::for_network(network);
        out.push(format!("rules {name} entries={}", schedule.entries().len()));
        for (i, RuleEntry { activation, rules }) in schedule.entries().iter().enumerate() {
            for (field, value) in activation_fields(activation)
                .into_iter()
                .chain(rules_fields(rules))
            {
                out.push(format!("rule {name} {i} {field}={value}"));
            }
        }
    }
    out
}

fn split_line(kind: &str, input: &str, s: FeeSplit) -> String {
    format!(
        "feesplit {kind} {input} = {} {} {} {}",
        s.total.bits(),
        s.worker_reward.bits(),
        s.endurance_deposit.bits(),
        s.burned.bits()
    )
}

/// The settlements the money guard must refuse, and one it must accept: `(case, refused)`.
fn guard_probes(challenge: &Hash32) -> Vec<(String, bool)> {
    let epoch = EpochId(1 + draw(challenge, "guard.epoch", 0) % (50 * HALVING_EPOCHS));
    let prev = EpochId(epoch.0 - 1);
    let emission = epoch_emission(epoch);
    let settled = IssuedBefore {
        issued_bits: issuance_cap(prev),
        latest_epoch: prev,
    };
    let after = IssuedBefore {
        issued_bits: issuance_cap(epoch),
        latest_epoch: epoch,
    };
    let over = IssuedBefore {
        issued_bits: issuance_cap(prev) + 1,
        latest_epoch: prev,
    };
    let refused =
        |network, before, e, minted| check_settlement_mint(network, before, e, minted).is_err();
    let mut out = Vec::new();
    for (network, name) in NETWORKS {
        out.push((
            format!("{name} epoch={} exact_emission", epoch.0),
            refused(network, settled, epoch, emission),
        ));
        out.push((
            format!("{name} epoch={} emission_plus_one_bit", epoch.0),
            refused(
                network,
                settled,
                epoch,
                emission.saturating_add(Amount::from_bits(1)),
            ),
        ));
        out.push((
            format!("{name} epoch={} mints_twice", epoch.0),
            refused(network, after, epoch, emission),
        ));
        out.push((
            format!("{name} epoch={} mints_for_an_earlier_epoch", epoch.0),
            refused(network, after, prev, Amount::from_bits(1)),
        ));
        out.push((
            format!("{name} epoch={} one_bit_above_schedule", epoch.0),
            refused(network, over, epoch, emission),
        ));
    }
    out
}

/// The report a release gives for `challenge` (see the module docs). The node adds the lines of
/// the checks that live outside the rules it seals with (its ledger's pool check), then `end`.
pub fn money_report(challenge: &Hash32) -> Vec<String> {
    let mut out = vec![
        REPORT_MAGIC.to_owned(),
        format!("challenge {}", hex(challenge.as_bytes())),
    ];
    for (network, name) in NETWORKS {
        out.push(format!("network_run {name} {}", network.run()));
    }
    for epoch in emission_probe_epochs(challenge) {
        out.push(format!(
            "emission {epoch} {}",
            epoch_emission(EpochId(epoch)).bits()
        ));
    }
    for epoch in [
        0,
        HALVING_EPOCHS - 1,
        10 * HALVING_EPOCHS,
        EMISSION_YEARS * HALVING_EPOCHS,
    ] {
        out.push(format!(
            "issuance_cap {epoch} {}",
            issuance_cap(EpochId(epoch))
        ));
    }
    for i in 0..FEE_PROBES as u64 {
        let fee =
            Amount::from_bits(draw(challenge, "fee", i) >> (draw(challenge, "fee.shift", i) % 40));
        let circulating = Amount::from_bits(draw(challenge, "circ", i) >> 4);
        let floor = Amount::from_bits(draw(challenge, "floor", i) >> 4);
        out.push(split_line(
            "compute",
            &fee.bits().to_string(),
            FeeSplit::compute(fee),
        ));
        out.push(split_line(
            "settle_unburned",
            &fee.bits().to_string(),
            FeeSplit::settle_unburned(fee),
        ));
        out.push(split_line(
            "charged_for_seal",
            &fee.bits().to_string(),
            FeeSplit::charged_for_seal(fee),
        ));
        out.push(split_line(
            "with_supply_guard",
            &format!("{}:{}:{}", fee.bits(), circulating.bits(), floor.bits()),
            FeeSplit::compute_with_supply_guard(fee, circulating, floor),
        ));
    }
    for (case, refused) in guard_probes(challenge) {
        out.push(format!(
            "guard settlement {case} {}",
            if refused { "refused" } else { "accepted" }
        ));
    }
    out.extend(rule_table_lines());
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Why a release's report was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConstitutionViolation {
    /// The report does not start with [`REPORT_MAGIC`] or answers another challenge.
    NotAnAnswer,
    /// A fact the running node states is missing from the release's report or differs there.
    Differs {
        expected: String,
        found: Option<String>,
    },
    /// A fee split pays out more or less than the fee.
    FeeNotConserved(String),
    /// A rule entry the release adds is not allowed (`reason`).
    BadNewEntry {
        network: String,
        index: usize,
        reason: &'static str,
    },
}

impl fmt::Display for ConstitutionViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnAnswer => f.write_str("the release did not answer the money-rule challenge"),
            Self::Differs { expected, found } => match found {
                Some(found) => write!(
                    f,
                    "the release states `{found}` where the money rules say `{expected}`"
                ),
                None => write!(f, "the release no longer states `{expected}`"),
            },
            Self::FeeNotConserved(line) => {
                write!(
                    f,
                    "the release splits a fee into more or less than the fee: `{line}`"
                )
            }
            Self::BadNewEntry {
                network,
                index,
                reason,
            } => write!(
                f,
                "rule entry {index} the release adds on {network}: {reason}"
            ),
        }
    }
}

impl std::error::Error for ConstitutionViolation {}

/// The key of a report line: everything that names the fact, without its value. Lines of one
/// key state one fact.
fn line_key(line: &str) -> String {
    if let Some(rest) = line.strip_prefix("rule ")
        && let Some((key, _)) = rest.split_once('=')
    {
        return format!("rule {key}");
    }
    if let Some((key, _)) = line.split_once(" = ") {
        return key.to_owned();
    }
    let mut words: Vec<&str> = line.split(' ').collect();
    if words.len() > 1 {
        words.pop();
    }
    words.join(" ")
}

/// Compares the report `theirs` a release gave with `own`, the running node's report for the same
/// challenge (see the module docs). `network` is the node's own network and `first_seen_epoch`
/// the epoch it first saw the release.
///
/// On the practice network a release of a later run starts a new chain, whose rule tables and
/// fee rules start again (`docs/UPGRADES.md` §7, *Restarting the practice network*): there only
/// the emission and the money guard are compared.
pub fn check_successor_report(
    own: &[String],
    theirs: &[String],
    network: NetworkProfile,
    first_seen_epoch: u64,
) -> Result<(), ConstitutionViolation> {
    if own.get(..2) != theirs.get(..2) {
        return Err(ConstitutionViolation::NotAnAnswer);
    }
    let their_facts: BTreeMap<String, &String> = theirs.iter().map(|l| (line_key(l), l)).collect();
    let name = network_name(network);
    let run_key = format!("network_run {name}");
    let restarts = network == NetworkProfile::TestnetBeta
        && their_facts.get(&run_key).map(|l| l.as_str())
            != own
                .iter()
                .find(|l| line_key(l) == run_key)
                .map(String::as_str);
    for line in own {
        let key = line_key(line);
        if restarts
            && (key.starts_with("rule")
                || key.starts_with("feesplit")
                || key.starts_with("network_run"))
        {
            continue;
        }
        let found = their_facts.get(&key);
        if key.starts_with("rules ") {
            // A release may add entries after the existing ones, never remove one.
            let entries = |l: &str| -> Option<usize> {
                l.rsplit_once("entries=").and_then(|(_, n)| n.parse().ok())
            };
            if found.and_then(|f| entries(f)) >= entries(line) {
                continue;
            }
        }
        match found {
            Some(found) if *found == line => {}
            found => {
                return Err(ConstitutionViolation::Differs {
                    expected: line.clone(),
                    found: found.map(|f| (*f).clone()),
                });
            }
        }
    }
    for line in theirs.iter().filter(|l| l.starts_with("feesplit ")) {
        let Some((_, values)) = line.split_once(" = ") else {
            continue;
        };
        let v: Vec<u128> = values.split(' ').filter_map(|x| x.parse().ok()).collect();
        if v.len() != 4 || v[1] + v[2] + v[3] != v[0] {
            return Err(ConstitutionViolation::FeeNotConserved(line.clone()));
        }
    }
    if !restarts {
        check_new_entries(own, &their_facts, name, first_seen_epoch)?;
    }
    Ok(())
}

/// Entries a release adds after the running node's on its own network: never genesis, and a
/// fixed one only from a day after the node first saw the release.
fn check_new_entries(
    own: &[String],
    their_facts: &BTreeMap<String, &String>,
    name: &str,
    first_seen_epoch: u64,
) -> Result<(), ConstitutionViolation> {
    let count = |facts: &dyn Fn(&str) -> Option<String>| -> usize {
        facts(&format!("rules {name}"))
            .and_then(|l| l.rsplit_once("entries=").and_then(|(_, n)| n.parse().ok()))
            .unwrap_or(0)
    };
    let own_count = count(&|k| own.iter().find(|l| line_key(l) == k).cloned());
    let their_count = count(&|k| their_facts.get(k).map(|l| (*l).clone()));
    let value = |index: usize, field: &str| -> Option<String> {
        their_facts
            .get(&format!("rule {name} {index} {field}"))
            .and_then(|l| l.split_once('=').map(|(_, v)| v.to_owned()))
    };
    for index in own_count..their_count {
        let bad = |reason| ConstitutionViolation::BadNewEntry {
            network: name.to_owned(),
            index,
            reason,
        };
        match value(index, "activation.kind").as_deref() {
            Some("signalled") => {}
            Some("fixed") => {
                let epoch: u64 = value(index, "activation.epoch")
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| bad("a fixed entry without an epoch"))?;
                if epoch < first_seen_epoch.saturating_add(FIXED_ENTRY_NOTICE_EPOCHS) {
                    return Err(bad(
                        "a fixed entry activating less than a day after this node first saw the release",
                    ));
                }
            }
            Some("genesis") => return Err(bad("a second genesis entry")),
            _ => return Err(bad("an entry with no activation")),
        }
    }
    Ok(())
}

/// The earliest epoch at which a rule entry that the release `theirs` adds after `own`'s entries
/// on `network` could activate: a fixed entry's epoch, or a signalled entry's start plus its
/// window and grace. `None` when it adds none.
pub fn first_new_rule_epoch(
    own: &[String],
    theirs: &[String],
    network: NetworkProfile,
) -> Option<u64> {
    let name = network_name(network);
    let facts: BTreeMap<String, &String> = theirs.iter().map(|l| (line_key(l), l)).collect();
    let entries = |l: Option<&String>| -> usize {
        l.and_then(|l| l.rsplit_once("entries=").and_then(|(_, n)| n.parse().ok()))
            .unwrap_or(0)
    };
    let key = format!("rules {name}");
    let own_count = entries(own.iter().find(|l| line_key(l) == key));
    let their_count = entries(facts.get(&key).copied());
    let value = |index: usize, field: &str| -> Option<u64> {
        facts
            .get(&format!("rule {name} {index} {field}"))
            .and_then(|l| l.split_once('=').and_then(|(_, v)| v.parse().ok()))
    };
    (own_count..their_count)
        .filter_map(|i| {
            value(i, "activation.epoch").or_else(|| {
                Some(
                    value(i, "activation.start_epoch")?
                        .saturating_add(value(i, "activation.window_epochs")?)
                        .saturating_add(value(i, "activation.grace_epochs")?),
                )
            })
        })
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(n: u8) -> Hash32 {
        Hash32([n; 32])
    }

    #[test]
    fn a_report_states_every_halving_and_its_own_challenge() {
        let r = money_report(&challenge(1));
        assert_eq!(r[0], REPORT_MAGIC);
        assert_eq!(
            r.iter().filter(|l| l.starts_with("emission ")).count(),
            EMISSION_PROBES
        );
        assert!(r.contains(&format!(
            "emission {} {}",
            HALVING_EPOCHS,
            epoch_emission(EpochId(HALVING_EPOCHS)).bits()
        )));
        // Other challenges draw other epochs.
        assert_ne!(
            emission_probe_epochs(&challenge(1)),
            emission_probe_epochs(&challenge(2))
        );
        // The money guard refuses every broken settlement and accepts the exact one.
        for l in r.iter().filter(|l| l.starts_with("guard settlement ")) {
            let mainnet_only = l.contains("one_bit_above_schedule") && !l.contains(" mainnet ");
            let should_accept = l.contains("exact_emission") || mainnet_only;
            assert_eq!(l.ends_with("accepted"), should_accept, "{l}");
        }
        // Every report of the same release agrees with itself.
        assert_eq!(
            check_successor_report(&r, &r, NetworkProfile::Mainnet, 0),
            Ok(())
        );
    }

    /// Proves CLAIM-UPG-01 and CLAIM-UPG-05.
    #[test]
    fn a_release_that_changes_the_money_rules_is_refused() {
        let own = money_report(&challenge(7));
        let refuse = |theirs: Vec<String>| {
            check_successor_report(&own, &theirs, NetworkProfile::Mainnet, 100).unwrap_err()
        };
        let edit =
            |pred: &dyn Fn(&String) -> bool, to: &dyn Fn(&String) -> String| -> Vec<String> {
                own.iter()
                    .map(|l| if pred(l) { to(l) } else { l.clone() })
                    .collect()
            };
        // More emission at one epoch.
        let first = own.iter().position(|l| l.starts_with("emission ")).unwrap();
        let mut more = own.clone();
        more[first] = format!("{}0", more[first]);
        assert!(matches!(
            refuse(more),
            ConstitutionViolation::Differs { .. }
        ));
        // A guard that no longer refuses a settlement minting one bit too much.
        let lax = edit(&|l| l.contains("emission_plus_one_bit"), &|l| {
            l.replace("refused", "accepted")
        });
        assert!(matches!(refuse(lax), ConstitutionViolation::Differs { .. }));
        // A guard that is gone altogether.
        let gone: Vec<String> = own
            .iter()
            .filter(|l| !l.starts_with("guard "))
            .cloned()
            .collect();
        assert!(matches!(
            refuse(gone),
            ConstitutionViolation::Differs { found: None, .. }
        ));
        // A fee split that keeps a bit for someone.
        let fee = edit(&|l| l.starts_with("feesplit compute "), &|l| {
            let (k, v) = l.split_once(" = ").unwrap();
            let mut n: Vec<u64> = v.split(' ').map(|x| x.parse().unwrap()).collect();
            n[1] += 1;
            format!("{k} = {} {} {} {}", n[0], n[1], n[2], n[3])
        });
        assert!(matches!(refuse(fee), ConstitutionViolation::Differs { .. }));
        // History rewritten: Mainnet's genesis supply floor changed.
        let history = edit(
            &|l| l.starts_with("rule mainnet 0 supply_floor_bps="),
            &|_| "rule mainnet 0 supply_floor_bps=0".to_owned(),
        );
        assert!(matches!(
            refuse(history),
            ConstitutionViolation::Differs { .. }
        ));
        // An answer to another challenge.
        assert_eq!(
            refuse(money_report(&challenge(8))),
            ConstitutionViolation::NotAnAnswer
        );
        // A fixed-epoch entry without a day's notice, and a second genesis.
        let with_entry = |kind: &str, epoch: u64| -> Vec<String> {
            let mut t = edit(&|l| l == "rules mainnet entries=1", &|_| {
                "rules mainnet entries=2".to_owned()
            });
            t.push(format!("rule mainnet 1 activation.kind={kind}"));
            t.push(format!("rule mainnet 1 activation.epoch={epoch}"));
            t
        };
        assert!(matches!(
            refuse(with_entry("fixed", 100 + FIXED_ENTRY_NOTICE_EPOCHS - 1)),
            ConstitutionViolation::BadNewEntry { .. }
        ));
        assert!(matches!(
            refuse(with_entry("genesis", 0)),
            ConstitutionViolation::BadNewEntry { .. }
        ));
        // Whereas a release that only adds an entry with notice, or a new fact, is fine.
        let mut fine = with_entry("fixed", 100 + FIXED_ENTRY_NOTICE_EPOCHS);
        fine.push("rule mainnet 0 a_new_field=false".to_owned());
        assert_eq!(
            check_successor_report(&own, &fine, NetworkProfile::Mainnet, 100),
            Ok(())
        );
        assert_eq!(
            first_new_rule_epoch(&own, &fine, NetworkProfile::Mainnet),
            Some(100 + FIXED_ENTRY_NOTICE_EPOCHS)
        );
        assert_eq!(
            first_new_rule_epoch(&own, &own, NetworkProfile::Mainnet),
            None
        );
    }

    #[test]
    fn a_new_practice_network_run_keeps_only_emission_and_the_guard() {
        let own = money_report(&challenge(3));
        let theirs: Vec<String> = own
            .iter()
            .map(|l| {
                if l.starts_with("network_run testnet ") {
                    "network_run testnet 999".to_owned()
                } else if l.starts_with("rule testnet 0 min_base_fee_bits=") {
                    "rule testnet 0 min_base_fee_bits=1".to_owned()
                } else {
                    l.clone()
                }
            })
            .collect();
        assert_eq!(
            check_successor_report(&own, &theirs, NetworkProfile::TestnetBeta, 0),
            Ok(())
        );
        // Mainnet never restarts: the same change is refused there.
        assert!(check_successor_report(&own, &theirs, NetworkProfile::Mainnet, 0).is_err());
        // And the emission still has to agree on a new run.
        let mut more = theirs.clone();
        let first = more
            .iter()
            .position(|l| l.starts_with("emission "))
            .unwrap();
        more[first] = format!("{}0", more[first]);
        assert!(check_successor_report(&own, &more, NetworkProfile::TestnetBeta, 0).is_err());
    }
}
