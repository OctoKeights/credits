// SPDX-License-Identifier: Apache-2.0

//! The kernel builds each epoch's Share-DAG with the rules in force for that network, so a
//! safeguard in the rule table reaches every node's share admission and seal judging.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_kernel::epoch::new_share_dag_with_history;
use xcr_types::{EpochId, Hash32};

/// Proves CLAIM-SAFE-21: on Mainnet, proving work is capped at 30% of an epoch's settlement and
/// committee weight from the genesis epoch.
#[test]
fn mainnet_caps_proving_work_at_thirty_percent_from_genesis() {
    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    assert_eq!(mainnet.rules_at(EpochId(0)).max_zk_work_share_bps, 3_000);
    for epoch in [0, 1, 1_000_000] {
        let dag = new_share_dag_with_history(&mainnet, EpochId(epoch), Hash32::ZERO, &[]);
        assert_eq!(dag.max_zk_share_bps, 3_000, "epoch {epoch}");
    }
}
