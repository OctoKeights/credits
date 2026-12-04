// SPDX-License-Identifier: Apache-2.0

//! The network, and the run of it, that a signature is made for.

use super::*;

/// Which network a signature belongs to: the network's chain id and the hash of the genesis
/// it started from. Every signed digest commits to both, so a signature made for the practice
/// network is worthless on mainnet, and one made before the practice network restarted from
/// epoch 0 is worthless after it.
///
/// Nodes and wallets get it from their network (`xcr_consensus::NetworkProfile::chain_domain`),
/// never from a peer or a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainDomain {
    /// The network's chain id, such as `xcr-mainnet-2027`.
    pub chain_id: &'static str,
    /// The hash naming the network's genesis: which run of the network this is.
    pub genesis_hash: Hash32,
}

impl ChainDomain {
    pub const fn new(chain_id: &'static str, genesis_hash: Hash32) -> Self {
        Self {
            chain_id,
            genesis_hash,
        }
    }
}
