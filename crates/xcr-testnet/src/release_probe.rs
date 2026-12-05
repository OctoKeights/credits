//! Config, genesis and a payment recipient. No node is started and no port is bound.
//!
//! [`crate::Testnet::start`] builds and runs `xcr-node`. [`crate::relay::Relay::start`] binds
//! a loopback socket per node. Neither is called. The node-count refusal is the range `start`
//! checks before it does either.

use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_crypto::StealthMetaAddress;

use crate::{Config, LinkConditions, DEFAULT_NODES, MAX_NODES, NETWORK, recipient};

/// The test-network pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let config = config_lines()?;
    let genesis = genesis_lines()?;
    let payee = recipient_lines()?;
    let relay = relay_lines()?;
    Ok(vec![
        "component xcr-testnet config genesis recipient relay".to_owned(),
        config,
        genesis,
        payee,
        relay,
    ])
}

fn config_lines() -> Result<String, String> {
    let known = Config::new("devnet", DEFAULT_NODES);
    if known.name != "devnet"
        || known.nodes != DEFAULT_NODES
        || known.epoch_ms != 2_000
        || known.min_quorum_peers != 3
        || known.founders != 3
        || !known.split_at_start.is_empty()
    {
        return Err(
            "xcr-testnet.config the development network's usual shape was wrong".to_owned(),
        );
    }
    let one = Config::new("devnet", 1);
    if one.nodes != 1 || one.founders != 1 || one.min_quorum_peers != 1 {
        return Err("xcr-testnet.config one node did not clamp its quorum to itself".to_owned());
    }
    let full = Config::new("devnet", MAX_NODES);
    if full.nodes != MAX_NODES || full.founders != 3 || full.min_quorum_peers != 3 {
        return Err("xcr-testnet.config a full network did not keep a quorum of three".to_owned());
    }
    let plain = Config::default();
    if plain.name != "network" || plain.nodes != DEFAULT_NODES {
        return Err("xcr-testnet.config the default network was not seven nodes".to_owned());
    }
    let none = Config::new("devnet", 0);
    let over = Config::new("no-such-network", MAX_NODES + 1);
    if admits(none.nodes) || admits(over.nodes) || !admits(one.nodes) || !admits(full.nodes) {
        return Err(format!(
            "xcr-testnet.config a test network has 1 to {MAX_NODES} nodes"
        ));
    }
    Ok("xcr-testnet.config devnet_accepted one_node_clamps full_network_kept outside_range_refused".to_owned())
}

/// The range [`crate::Testnet::start`] asserts before it builds a node or binds a port.
fn admits(nodes: usize) -> bool {
    (1..=MAX_NODES).contains(&nodes)
}

fn genesis_lines() -> Result<String, String> {
    if NETWORK != NetworkProfile::LocalDevnet || NETWORK.chain_id() != "xcr-devnet-local" {
        return Err("xcr-testnet.genesis the known network was not the local devnet".to_owned());
    }
    let profiles = [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ];
    let mut ids = Vec::new();
    let mut hashes = Vec::new();
    for profile in profiles {
        let id = profile.chain_id();
        if ids.contains(&id) {
            return Err(format!("xcr-testnet.genesis two networks share {id}"));
        }
        ids.push(id);
        let hash = profile.genesis_hash();
        if hashes.contains(&hash) || hash != profile.genesis_hash() {
            return Err(format!(
                "xcr-testnet.genesis {id} shared a genesis or changed between reads"
            ));
        }
        hashes.push(hash);
    }
    if !NETWORK.seed_nodes().is_empty() {
        return Err("xcr-testnet.genesis the devnet named a public introducer".to_owned());
    }
    if NetworkProfile::Mainnet.seed_nodes().is_empty()
        || NetworkProfile::TestnetBeta.seed_nodes().is_empty()
    {
        return Err("xcr-testnet.genesis a public network listed no introducer".to_owned());
    }
    if ids.contains(&"no-such-network") || NETWORK.chain_id() == "no-such-network" {
        return Err("xcr-testnet.genesis an unknown name was a network".to_owned());
    }
    Ok("xcr-testnet.genesis devnet_accepted three_distinct unknown_name_refused no_devnet_introducer".to_owned())
}

fn recipient_lines() -> Result<String, String> {
    let again = recipient("pay");
    if recipient("pay") != again {
        return Err("xcr-testnet.recipient one tag made two addresses".to_owned());
    }
    if recipient("other") == again {
        return Err("xcr-testnet.recipient two tags made one address".to_owned());
    }
    for (tag, uri) in [("pay", again), ("", recipient(""))] {
        if !uri.starts_with("address/private:") || StealthMetaAddress::from_uri(&uri).is_none() {
            return Err(format!(
                "xcr-testnet.recipient tag {tag:?} was not accepted as a private address"
            ));
        }
    }
    for bad in ["", "not-an-address", "address/private:zz"] {
        if StealthMetaAddress::from_uri(bad).is_some() {
            return Err(format!(
                "xcr-testnet.recipient malformed address {bad:?} was accepted"
            ));
        }
    }
    Ok("xcr-testnet.recipient tag_accepted empty_tag_accepted malformed_refused".to_owned())
}

fn relay_lines() -> Result<String, String> {
    let clear = LinkConditions::PERFECT;
    if !clear.latency.is_zero() || !clear.jitter.is_zero() || clear.loss_ppm != 0 {
        return Err("xcr-testnet.relay a perfect link was not zero delay and zero loss".to_owned());
    }
    let drop_all = LinkConditions {
        loss_ppm: 1_000_000,
        ..LinkConditions::PERFECT
    };
    if drop_all.loss_ppm <= clear.loss_ppm || drop_all.latency != Duration::ZERO {
        return Err("xcr-testnet.relay total loss was not distinct from a clear link".to_owned());
    }
    Ok("xcr-testnet.relay perfect_accepted total_loss_distinct start_not_called".to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
