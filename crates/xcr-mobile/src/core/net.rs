//! Light-client networking: the wallet's own lists of nodes and an RPC pool that moves between
//! them.
//!
//! A phone doesn't run a node, so it talks to other people's. It keeps its own list of them
//! ([`xcr_net::PeerBook`]): the built-in seeds only introduce it to others, requests go to the
//! nodes it was introduced to, and answers are checked against a node introduced by someone else.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse, PeerBook, PersistentRpcChannel, rpc_call};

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
            Self::Mainnet => "Main network",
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

/// The wallet's own lists of nodes, one per network ([`PeerBook`]), shared by the poller, the
/// command thread and the phone miner. Built-in seeds only introduce; requests go to the nodes
/// the wallet was introduced to, and the lists are saved in the app's folder.
#[derive(Clone)]
pub struct Nodes {
    testnet: Arc<Mutex<PeerBook>>,
    mainnet: Arc<Mutex<PeerBook>>,
}

impl Default for Nodes {
    /// Lists kept in memory only (an offline controller, tests).
    fn default() -> Self {
        Self::open(None)
    }
}

impl Nodes {
    /// The lists saved in `dir` (`peers-testnet.txt`, `peers-mainnet.txt`), or in memory only.
    pub fn open(dir: Option<&Path>) -> Self {
        let book = |network: Network| {
            Arc::new(Mutex::new(PeerBook::open(
                dir.map(|d| d.join(format!("peers-{}.txt", network.code()))),
                &network.seeds(),
            )))
        };
        Self {
            testnet: book(Network::Testnet),
            mainnet: book(Network::Mainnet),
        }
    }

    pub fn book(&self, network: Network) -> Arc<Mutex<PeerBook>> {
        Arc::clone(match network {
            Network::Testnet => &self.testnet,
            Network::Mainnet => &self.mainnet,
        })
    }

    /// The node requests on `network` go to now.
    pub fn get(&self, network: Network) -> SocketAddr {
        let fallback = || network.seeds()[0];
        self.book(network)
            .lock()
            .unwrap()
            .current(&xcr_crypto::os_random_32())
            .unwrap_or_else(fallback)
    }

    /// Asks for introductions on `network` when its list is short. The network calls run on a
    /// copy, so nothing waits on the lock meanwhile.
    pub fn introduce_if_short(&self, network: Network) {
        let book = self.book(network);
        let mut copy = {
            let b = book.lock().unwrap();
            if !b.needs_introductions() {
                return;
            }
            b.clone()
        };
        // Nodes on the same Wi-Fi first: no server on the internet needed for them.
        let port = match network {
            Network::Testnet => 9501,
            Network::Mainnet => 9500,
        };
        let nearby = xcr_net::find_nearby_nodes(&[port], Duration::from_millis(800));
        for addr in &nearby {
            copy.add_nearby(*addr);
        }
        if copy.introduce_over_rpc(CALL_TIMEOUT) > 0 || !nearby.is_empty() {
            *book.lock().unwrap() = copy;
        }
    }
}

/// A persistent channel to the node in use, moving to another node from the wallet's list when
/// a call fails.
pub struct RpcPool {
    network: Network,
    book: Arc<Mutex<PeerBook>>,
    target: SocketAddr,
    channel: Option<PersistentRpcChannel>,
}

/// Nodes tried for one call before giving up.
const TRIES_PER_CALL: usize = 3;

impl RpcPool {
    pub fn new(network: Network, nodes: Nodes) -> Self {
        let target = nodes.get(network);
        Self {
            network,
            book: nodes.book(network),
            target,
            channel: None,
        }
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.target
    }

    /// Drops the open connection, e.g. after the app was backgrounded and the socket is stale.
    pub fn reset(&mut self) {
        self.channel = None;
    }

    /// Calls the node in use, moving to another one from the list when it doesn't answer.
    pub fn call(&mut self, req: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "no nodes known");
        for _ in 0..TRIES_PER_CALL {
            match self.call_current(req) {
                Ok(resp) => {
                    self.book.lock().unwrap().worked(self.target);
                    return Ok(resp);
                }
                Err(e) => {
                    last_err = e;
                    self.move_off_current();
                }
            }
        }
        Err(last_err)
    }

    /// Stops using the current node (it failed, or disagreed with others) and picks another.
    pub fn move_off_current(&mut self) {
        self.channel = None;
        let mut book = self.book.lock().unwrap();
        book.failed(self.target);
        if let Some(next) = book.current(&xcr_crypto::os_random_32()) {
            self.target = next;
        }
    }

    /// Asks another node, introduced by someone else, the same question, to check the answer of
    /// the node in use. `None` when no other node is known or it didn't answer.
    pub fn second_opinion(
        &self,
        req: &NodeRpcRequest,
        not: &[SocketAddr],
    ) -> Option<(SocketAddr, NodeRpcResponse)> {
        let book = self.book.lock().unwrap();
        let entropy = xcr_crypto::os_random_32();
        let mut other = book.second_opinion(self.target, &entropy)?;
        if not.contains(&other) {
            other = book.second_opinion(self.target, &xcr_crypto::os_random_32())?;
            if not.contains(&other) {
                return None;
            }
        }
        drop(book);
        rpc_call(other, req, CALL_TIMEOUT).ok().map(|r| (other, r))
    }

    /// Asks `addr` directly, outside the pool's connection.
    pub fn ask(&self, addr: SocketAddr, req: &NodeRpcRequest) -> Option<NodeRpcResponse> {
        rpc_call(addr, req, CALL_TIMEOUT).ok()
    }

    /// Records that `addr` gave a wrong answer.
    pub fn report_wrong(&self, addr: SocketAddr) {
        self.book.lock().unwrap().failed(addr);
    }

    fn call_current(&mut self, req: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let target = self.target;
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
