//! Light-client networking: seed node lists and an RPC pool that fails over between them.
//!
//! Mobile links drop and change all the time (Wi-Fi to cellular, tunnels, sleep), so unlike the
//! desktop, which prefers its own local node, mobile rotates through every public seed and
//! remembers whichever one last answered.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse, PersistentRpcChannel, rpc_call};

const CALL_TIMEOUT: Duration = Duration::from_millis(2_500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Testnet,
    Mainnet,
}

impl Network {
    pub fn label(self) -> &'static str {
        match self {
            Self::Testnet => "Practice network",
            Self::Mainnet => "Mainnet",
        }
    }

    /// The consensus network profile, which also picks the wallet's keys.
    pub fn profile(self) -> xcr_consensus::NetworkProfile {
        match self {
            Self::Testnet => xcr_consensus::NetworkProfile::TestnetBeta,
            Self::Mainnet => xcr_consensus::NetworkProfile::Mainnet,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Testnet => "testnet",
            Self::Mainnet => "mainnet",
        }
    }

    pub fn from_code(s: &str) -> Self {
        if s == "mainnet" {
            Self::Mainnet
        } else {
            Self::Testnet
        }
    }

    pub fn seeds(self) -> Vec<SocketAddr> {
        let raw = match self {
            Self::Testnet => xcr_consensus::TESTNET_SEED_NODES,
            Self::Mainnet => xcr_consensus::MAINNET_SEED_NODES,
        };
        raw.iter().filter_map(|s| s.parse().ok()).collect()
    }
}

/// Index of the seed that last answered, shared between the poller and the command thread so
/// signed transactions go to a node we know is reachable.
#[derive(Clone, Default)]
pub struct HealthySeed(Arc<AtomicUsize>);

impl HealthySeed {
    pub fn get(&self, network: Network) -> SocketAddr {
        let seeds = network.seeds();
        seeds[self.0.load(Ordering::Relaxed) % seeds.len()]
    }

    fn set(&self, index: usize) {
        self.0.store(index, Ordering::Relaxed);
    }
}

/// A persistent channel to one seed, rotating to the next one when a call fails.
pub struct RpcPool {
    network: Network,
    seeds: Vec<SocketAddr>,
    index: usize,
    channel: Option<PersistentRpcChannel>,
    healthy: HealthySeed,
}

impl RpcPool {
    pub fn new(network: Network, healthy: HealthySeed) -> Self {
        let seeds = network.seeds();
        let index = healthy.0.load(Ordering::Relaxed) % seeds.len();
        Self {
            network,
            seeds,
            index,
            channel: None,
            healthy,
        }
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.seeds[self.index]
    }

    /// Drops the open connection, e.g. after the app was backgrounded and the socket is stale.
    pub fn reset(&mut self) {
        self.channel = None;
    }

    /// Tries each seed once, starting with the last one that worked.
    pub fn call(&mut self, req: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "no seed nodes");
        for _ in 0..self.seeds.len() {
            match self.call_current(req) {
                Ok(resp) => {
                    self.healthy.set(self.index);
                    return Ok(resp);
                }
                Err(e) => {
                    last_err = e;
                    self.channel = None;
                    self.index = (self.index + 1) % self.seeds.len();
                }
            }
        }
        Err(last_err)
    }

    fn call_current(&mut self, req: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let target = self.seeds[self.index];
        if let Some(ch) = self.channel.as_mut() {
            if let Ok(resp) = ch.call(req, CALL_TIMEOUT) {
                return Ok(resp);
            }
            self.channel = None;
        }
        match PersistentRpcChannel::connect(target) {
            Ok(mut ch) => {
                let resp = ch.call(req, CALL_TIMEOUT)?;
                self.channel = Some(ch);
                Ok(resp)
            }
            Err(_) => rpc_call(target, req, CALL_TIMEOUT),
        }
    }
}
