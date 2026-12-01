//! Where Desktop sends wallet requests.
//!
//! Every wallet request (balances, payments, contract operations, history, the exchange, the
//! Family, Offline, Merchant, Together and Ownership tabs, trade plans) asks
//! [`wallet_rpc_endpoint`] where to go. The rule:
//!
//! 1. Desktop's own node for the active network, when it is running **and** the background
//!    poller has seen it caught up with the network ([`caught_up`]).
//! 2. Otherwise the fallback, [`fallback_rpc_endpoint`].
//!
//! A node that has just started still holds an empty or old ledger, and would show wrong
//! balances until it has synced, so starting the node does not move wallet requests to it. The
//! poller checks the own node about every 1.5 seconds ([`SyncWatch::check`]): it asks the node
//! and the fallback for their telemetry and compares how far each has got. Only once the node
//! is within one epoch and [`TX_SLACK`] finalized transactions of the fallback do wallet
//! requests go to it. If the node falls behind, stops or stops answering, requests go back to
//! the fallback at the next check, or at once when the node is stopped or restarted.
//!
//! When the fallback can't be reached to compare with, the earlier verdict stands. After
//! [`REFERENCE_MISSES`] failed checks in a row, a node that holds any chain at all is used
//! anyway: the fallback can't answer wallet requests either, so the own node is the only place
//! left to ask.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse};

use super::{ActiveNetworkMode, MAINNET_SEEDS, PollerRpcPool, TESTNET_SEEDS};

/// Holds the port of Desktop's own node for one network while it runs.
pub(crate) type PortSlot = Arc<Mutex<Option<u16>>>;

/// How many finalized transactions the own node may trail the fallback by and still count as
/// caught up: payments that are still spreading between nodes.
pub(crate) const TX_SLACK: u64 = 16;

/// Failed fallback checks in a row before a node holding a chain is used without comparing.
pub(crate) const REFERENCE_MISSES: u32 = 3;

/// The own-node port last seen caught up, per network (`0`: none). Ports change on every node
/// start, and [`forget_port`] clears a port when its node starts or stops, so a verdict never
/// outlives the node it was made for.
static CAUGHT_UP_PORT: [AtomicU16; 2] = [AtomicU16::new(0), AtomicU16::new(0)];

fn net_index(mode: ActiveNetworkMode) -> usize {
    match mode {
        ActiveNetworkMode::PracticeTestnet => 0,
        ActiveNetworkMode::MainnetLiveOrStandby => 1,
    }
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Where a wallet request for `mode` goes: Desktop's own node when it runs and is caught up,
/// else the fallback.
pub(crate) fn wallet_rpc_endpoint(
    mode: ActiveNetworkMode,
    t_port: &PortSlot,
    m_port: &PortSlot,
) -> SocketAddr {
    choose_endpoint(
        mode,
        own_node_port(mode, t_port, m_port),
        caught_up_port(mode),
    )
}

/// The port of Desktop's own node for `mode`, while it runs.
pub(crate) fn own_node_port(
    mode: ActiveNetworkMode,
    t_port: &PortSlot,
    m_port: &PortSlot,
) -> Option<u16> {
    match mode {
        ActiveNetworkMode::PracticeTestnet => *t_port.lock().unwrap(),
        ActiveNetworkMode::MainnetLiveOrStandby => *m_port.lock().unwrap(),
    }
}

/// The endpoint rule, apart from the shared slots: the own node only when the port that is
/// running is the one seen caught up.
fn choose_endpoint(
    mode: ActiveNetworkMode,
    own_port: Option<u16>,
    caught_up_port: Option<u16>,
) -> SocketAddr {
    match own_port {
        Some(p) if caught_up_port == Some(p) => local(p),
        _ => fallback_rpc_endpoint(mode),
    }
}

/// Where wallet requests go when Desktop's own node can't take them (earning is off, or the node
/// is still catching up), and the second try for reads the own node didn't answer.
///
/// For now this is the first built-in server. This is the only place Desktop names one for
/// wallet traffic: a later change replaces it with the shared wallet-side peer handling (peers
/// learned from several introductions, answers checked across them).
pub(crate) fn fallback_rpc_endpoint(mode: ActiveNetworkMode) -> SocketAddr {
    let seed = match mode {
        ActiveNetworkMode::PracticeTestnet => TESTNET_SEEDS[0],
        ActiveNetworkMode::MainnetLiveOrStandby => MAINNET_SEEDS[0],
    };
    seed.parse().expect("built-in server addresses parse")
}

fn caught_up_port(mode: ActiveNetworkMode) -> Option<u16> {
    match CAUGHT_UP_PORT[net_index(mode)].load(Ordering::Relaxed) {
        0 => None,
        p => Some(p),
    }
}

fn set_caught_up_port(mode: ActiveNetworkMode, port: Option<u16>) {
    CAUGHT_UP_PORT[net_index(mode)].store(port.unwrap_or(0), Ordering::Relaxed);
}

/// Drops any caught-up verdict for `port`: called when a node starts on it or stops.
pub(crate) fn forget_port(port: u16) {
    for slot in &CAUGHT_UP_PORT {
        let _ = slot.compare_exchange(port, 0, Ordering::Relaxed, Ordering::Relaxed);
    }
}

/// How far a node has got along the chain, from its telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainProgress {
    pub epoch: u64,
    pub finalized_txs: u64,
}

impl ChainProgress {
    pub(crate) fn from_response(resp: &NodeRpcResponse) -> Option<Self> {
        match resp {
            NodeRpcResponse::NetworkTelemetry {
                epoch,
                finalized_tx_count,
                ..
            }
            | NodeRpcResponse::Status {
                epoch,
                finalized_tx_count,
                ..
            } => Some(Self {
                epoch: epoch.0,
                finalized_txs: *finalized_tx_count,
            }),
            _ => None,
        }
    }

    /// Whether the node holds any chain at all (a node that has never synced holds none).
    fn has_chain(self) -> bool {
        self.epoch > 0 || self.finalized_txs > 0
    }
}

/// Whether `own` has caught up with `reference`: at most one epoch behind (the other may just
/// have moved on) and at most [`TX_SLACK`] finalized transactions behind.
pub(crate) fn caught_up(own: ChainProgress, reference: ChainProgress) -> bool {
    own.epoch.saturating_add(1) >= reference.epoch
        && own.finalized_txs.saturating_add(TX_SLACK) >= reference.finalized_txs
}

/// The verdict for one check. `previous` is the verdict for the same port from the last check,
/// `misses` the failed fallback checks in a row so far, this one included.
fn verdict(
    own: Option<ChainProgress>,
    reference: Option<ChainProgress>,
    previous: bool,
    misses: u32,
) -> bool {
    match (own, reference) {
        (None, _) => false,
        (Some(o), Some(r)) => caught_up(o, r),
        (Some(o), None) => previous || (misses >= REFERENCE_MISSES && o.has_chain()),
    }
}

/// The poller's check of the own node (see the module notes).
#[derive(Default)]
pub(crate) struct SyncWatch {
    reference_misses: u32,
}

impl SyncWatch {
    /// Checks the own node for `mode` (running on `own_port`, if it runs), records whether
    /// wallet requests may go to it, and returns telemetry for the screen: the own node's when
    /// requests go there, else the fallback's.
    pub(crate) fn check(
        &mut self,
        mode: ActiveNetworkMode,
        own_port: Option<u16>,
        pool: &mut PollerRpcPool,
    ) -> Option<NodeRpcResponse> {
        let fallback = fallback_rpc_endpoint(mode);
        let req = NodeRpcRequest::GetNetworkTelemetry;
        let Some(port) = own_port else {
            set_caught_up_port(mode, None);
            return pool.call_prefer_primary(fallback, fallback, &req).ok();
        };
        let own_resp = PollerRpcPool::call_slot(
            &mut pool.primary_chan,
            local(port),
            &req,
            Duration::from_millis(200),
        )
        .ok();
        let ref_resp = PollerRpcPool::call_slot(
            &mut pool.fallback_chan,
            fallback,
            &req,
            Duration::from_millis(850),
        )
        .ok();
        let own = own_resp.as_ref().and_then(ChainProgress::from_response);
        let reference = ref_resp.as_ref().and_then(ChainProgress::from_response);
        self.reference_misses = match reference {
            Some(_) => 0,
            None => self.reference_misses.saturating_add(1),
        };
        let previous = caught_up_port(mode) == Some(port);
        let ok = verdict(own, reference, previous, self.reference_misses);
        set_caught_up_port(mode, ok.then_some(port));
        if ok {
            own_resp.or(ref_resp)
        } else {
            ref_resp.or(own_resp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: ActiveNetworkMode = ActiveNetworkMode::PracticeTestnet;
    const M: ActiveNetworkMode = ActiveNetworkMode::MainnetLiveOrStandby;

    fn p(epoch: u64, finalized_txs: u64) -> ChainProgress {
        ChainProgress {
            epoch,
            finalized_txs,
        }
    }

    #[test]
    fn caught_up_own_node_takes_wallet_requests_per_network() {
        assert_eq!(
            choose_endpoint(T, Some(40_001), Some(40_001)),
            local(40_001)
        );
        assert_eq!(
            choose_endpoint(M, Some(40_002), Some(40_002)),
            local(40_002)
        );
    }

    #[test]
    fn no_own_node_means_the_fallback_per_network() {
        assert_eq!(choose_endpoint(T, None, None), fallback_rpc_endpoint(T));
        assert_eq!(choose_endpoint(M, None, None), fallback_rpc_endpoint(M));
        assert_eq!(fallback_rpc_endpoint(T), TESTNET_SEEDS[0].parse().unwrap());
        assert_eq!(fallback_rpc_endpoint(M), MAINNET_SEEDS[0].parse().unwrap());
        assert_ne!(fallback_rpc_endpoint(T), fallback_rpc_endpoint(M));
    }

    #[test]
    fn a_node_still_catching_up_gets_no_wallet_requests() {
        // Running, but never seen caught up.
        assert_eq!(
            choose_endpoint(T, Some(40_003), None),
            fallback_rpc_endpoint(T)
        );
        assert_eq!(
            choose_endpoint(M, Some(40_003), None),
            fallback_rpc_endpoint(M)
        );
        // A verdict for an earlier node (another port) doesn't carry over.
        assert_eq!(
            choose_endpoint(M, Some(40_004), Some(40_003)),
            fallback_rpc_endpoint(M)
        );
    }

    #[test]
    fn catching_up_rule() {
        assert!(caught_up(p(10, 500), p(10, 500)));
        assert!(caught_up(p(11, 520), p(10, 500)));
        // The fallback may have just moved to the next epoch.
        assert!(caught_up(p(9, 500), p(10, 500)));
        assert!(caught_up(p(10, 500 - TX_SLACK), p(10, 500)));
        // A fresh node, an old ledger, too many missing payments.
        assert!(!caught_up(p(0, 0), p(10, 500)));
        assert!(!caught_up(p(8, 500), p(10, 500)));
        assert!(!caught_up(p(10, 500 - TX_SLACK - 1), p(10, 500)));
        // Before launch everyone is at the start.
        assert!(caught_up(p(0, 0), p(0, 0)));
    }

    #[test]
    fn verdict_without_the_fallback_to_compare() {
        // The own node isn't answering.
        assert!(!verdict(None, Some(p(10, 500)), true, 0));
        // Compared: the comparison decides, whatever came before.
        assert!(!verdict(Some(p(0, 0)), Some(p(10, 500)), true, 0));
        assert!(verdict(Some(p(10, 500)), Some(p(10, 500)), false, 0));
        // Fallback unreachable: the earlier verdict stands...
        assert!(verdict(Some(p(10, 500)), None, true, 1));
        assert!(!verdict(Some(p(10, 500)), None, false, 1));
        // ...until it has failed a few times in a row; then a node holding a chain is used.
        assert!(verdict(Some(p(10, 500)), None, false, REFERENCE_MISSES));
        assert!(!verdict(Some(p(0, 0)), None, false, REFERENCE_MISSES));
    }

    #[test]
    fn forgetting_a_port_clears_only_its_verdict() {
        // Ports in this test are not used by any other test.
        set_caught_up_port(T, Some(41_001));
        set_caught_up_port(M, Some(41_002));
        forget_port(41_001);
        assert_eq!(caught_up_port(T), None);
        assert_eq!(caught_up_port(M), Some(41_002));
        forget_port(41_002);
        assert_eq!(caught_up_port(M), None);
    }
}
