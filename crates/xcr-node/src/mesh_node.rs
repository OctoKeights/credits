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

//! **True Distributed Multi-Peer P2P Node Engine (`xcr-node peer`)**.
//!
//! Each `MeshPeerConfig` instance holds **only its own persistent node identity** (`node_identity.bin`)
//! and auto-generated spendable **`miner.wallet`** (`XCRSEED1`), discovers peers via Kademlia XOR DHT
//! and STUN reflection + UDP hole-punching, encrypts all mesh traffic with quadruple-DH Noise
//! `SessionCipher`s, continuously mines & seals PoNC epochs (`Epoch 0 -> 1 -> 2 -> ...`) with
//! automatic solo-miner `Pocket` payouts and `70/15/15` `SecurityEndurancePool` smoothing, settles
//! 1-RTT `FastTransfer` Bulletproof payments, and syncs arbitrarily large ledgers in **`<1,200-byte`
//! MTU-safe WAN chunks**.
//!
//! This file holds `NodeState`, the state one node keeps while it runs. What the node does with
//! it is in the modules below, one topic each: starting up (`startup`), the main loop (`tick`),
//! mining and sealing (`mine_and_vote`, `seal_agreement`, `seal_apply`), payments (`fast_pay`,
//! `payment_verify`, `payment_guards`, `votes`, `commits`), contract operations
//! (`contract_ops`, `contract_routing`), peers and sync (`peers`, `peer_handlers`, `frames`,
//! `gossip_outbox`, `wan_sync`, `sync_handlers`) and client requests (`client_rpc` and the
//! `rpc_*` and `stealth_*` modules).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    BatchVote, BitcoinGenesisChainProof, COMMITTEE_DECODE_BOUND, GENESIS_CROSSING_CONFIRMATIONS,
    InclusionProof, MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_GENESIS_UNIX, MAX_VOTE_BATCH,
    NetworkProfile, ProtocolRules, QuorumCertificate, QuorumCommittee, QuorumMember, RuleSchedule,
    VerifiableGenesisBeacon, VerifiedVoteCache, VoteBatch, tx_signing_digest,
};
use xcr_crypto::{
    HandshakeAuthError, HybridKeyBundle, InitiatorHandshake, Keypair, PeerIdentity, PublicKey,
    STEALTH_KEM_CT_BYTES, STEALTH_META_ADDRESS_BYTES, SessionCipher, Signature, SignatureScheme,
    SpendSignatureError, StealthMetaAddress, domain_hash, handshake_network_id, stealth_address_id,
    verify_account_spend,
};
use xcr_kernel::seal_chain::{SealLink, SealProof};
#[cfg(test)]
use xcr_net::MAX_EPOCH_SEAL_SHARES;
use xcr_net::SealReserves;
use xcr_net::p2p::SealHeader;
use xcr_net::{
    ChannelTag, HolePunchPlan, InboundHandshakes, KademliaRoutingTable, LanRendezvousBeacon,
    NatDetector, NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket, P2pMessage, PeerDescriptor,
    SyncItem, UdpQuicEndpoint, WireFrame, hello_chain_id_hash, paginate_sync_items,
};
#[cfg(test)]
use xcr_ponc::MAX_CPU_SHARES_PER_WORKER;
use xcr_ponc::{
    ComputeShare, DIFFICULTY_Q8_ONE_BIT, EpochShareDag, MIN_ZK_ZERO_BITS, PoncVmConfig, WorkProof,
    canonical_cpu_share_weight_at_q8, execute_ponc_vm, share_worker, zk_fold_context_hash,
};
use xcr_storage::{PersistentLedger, StoredPocket, WalRecord};
use xcr_types::{
    AccountError, Address, Amount, ChainDomain, EpochId, Hash32, PocketState,
    SecurityEndurancePool, Transaction, TransactionKind,
};
use xcr_zk::{BulletproofRange64, PedersenCommitment};

use crate::build_light_account_proof;
use crate::genesis_unlock::{GenesisProofVerdict, GenesisUnlock, judge_genesis_proof};

mod anchors;
mod client_rpc;
mod commits;
mod contract_ops;
mod contract_routing;
mod data_folder;
mod epoch_shares;
mod epoch_state;
mod fast_pay;
mod frames;
mod genesis;
mod gossip_outbox;
mod gpu_prover;
mod handovers;
mod identity;
mod mine_and_vote;
mod payment_guards;
mod payment_handlers;
mod payment_verify;
mod peer_handlers;
mod peers;
mod ponc_miner;
mod pool_spend_handlers;
mod pool_spends;
mod rate_limits;
mod seal_agreement;
mod seal_apply;
mod seal_chain_store;
mod seal_snapshot_store;
mod side_log;
mod startup;
mod stealth_handlers;
mod stealth_store;
mod sync_handlers;
mod tick;
mod votes;
mod wan_sync;

use anchors::*;
use client_rpc::*;
use commits::*;
use contract_routing::*;
pub use data_folder::*;
use epoch_shares::*;
use epoch_state::*;
use fast_pay::*;
use gossip_outbox::*;
pub use gpu_prover::*;
use identity::*;
use payment_guards::check_reserves;
use payment_verify::*;
pub use peers::*;
pub use ponc_miner::*;
use pool_spend_handlers::*;
pub(crate) use pool_spends::*;
use rate_limits::*;
pub(crate) use seal_apply::*;
pub use startup::*;
pub(crate) use stealth_store::*;
use votes::*;
use wan_sync::*;

/// Locks `m`, recovering the data if another thread panicked while holding it. A poisoned
/// lock otherwise makes every later `lock().unwrap()` panic too, spreading one thread's
/// failure to the whole node.
fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a served catch-up snapshot is: the seal it was taken right after, its state root and
/// the length of the chain handed with it.
type SyncSnapshotKey = (EpochId, Hash32, usize);

/// Everything the mesh node's event loop works on, owned by the loop (`NodeState::step`).
struct NodeState {
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    actual_bind: SocketAddr,
    admin_token: xcr_secrets::ZeroizingSeed,
    awaiting_initial_sync: bool,
    beacon_file: PathBuf,
    bg_gpu_zk_pool: BackgroundGpuZkPool,
    bg_ponc_pool: BackgroundPoncPool,
    boot_instant: Instant,
    bp_pool: BulletproofVerifierPool,
    btc_proof_rx: Option<mpsc::Receiver<BitcoinGenesisChainProof>>,
    bundle_sent_to: BTreeSet<SocketAddr>,
    cfg: MeshPeerConfig,
    /// The network every signature this node checks or makes is bound to, from `cfg.network`.
    chain: ChainDomain,
    commit_tracker: CommitTracker,
    committee: Option<QuorumCommittee>,
    committee_history: VecDeque<QuorumCommittee>,
    dht: KademliaRoutingTable,
    endpoint: UdpQuicEndpoint,
    endurance_pool: SecurityEndurancePool,
    epoch_start_tx_count: usize,
    epoch_started_at: Instant,
    epoch_state_writer: EpochStateWriter,
    failed_sync_peers: BTreeMap<SocketAddr, Instant>,
    genesis_headers_file: PathBuf,
    /// The proof this node unlocked `Epoch 0` with, in its shortest form, kept to hand to peers
    /// still in standby.
    genesis_proof: Option<GenesisUnlock>,
    /// When each peer was last sent `genesis_proof` on request, so one peer cannot have the
    /// whole proof sent to it over and over.
    genesis_proof_served: BTreeMap<SocketAddr, Instant>,
    /// When this node, in standby, last asked a peer for the genesis proof, and how many times
    /// it has asked (the peers are asked in turn).
    genesis_proof_asked: (Instant, usize),
    gossip_outbox: GossipOutbox,
    handshake_counter: u64,
    has_mined_current_epoch: bool,
    identity: PeerIdentity,
    in_flight_client_txs: BTreeSet<Hash32>,
    in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>>,
    /// Handshakes other nodes started with us that haven't proven an identity yet. A peer gets
    /// a session only once its handshake has (`xcr_net::handshake`).
    inbound_handshakes: InboundHandshakes,
    /// Peers dropped for not saying `Hello` in time, and when: not dialled again until
    /// [`HELLO_BACKOFF`] has passed.
    hello_backoff: BTreeMap<SocketAddr, Instant>,
    /// The peers last written to `peers.txt` ([`PEERS_FILE`]).
    saved_peers: Vec<SocketAddr>,
    /// A few long-standing outbound peers kept across restarts, dialled first and never
    /// evicted for newcomers ([`ANCHORS_FILE`]).
    anchors: AnchorSet,
    known_targets: BTreeSet<SocketAddr>,
    /// When this node last handshook again with a known peer because of a packet it could
    /// not open ([`NodeState::rehandshake_after_unreadable_frame`]).
    rehandshake_at: BTreeMap<SocketAddr, Instant>,
    lan_beacon: Option<LanRendezvousBeacon>,
    last_anti_entropy: Instant,
    last_maintenance: Instant,
    last_peer_gossip: Instant,
    last_peer_sweep: Instant,
    last_seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    /// When `check_peer_versions` last warned that an upgrade is needed.
    last_upgrade_warning: Option<Instant>,
    last_wal_flush: Instant,
    ledger: PersistentLedger,
    local_address: Address,
    local_reward_pk: PublicKey,
    local_val_pk: PublicKey,
    main_loop_mine_epoch: EpochId,
    main_loop_mine_nonce: u64,
    nat_detector: NatDetector,
    next_vote_req_id: u64,
    non_equivocation_locks: BTreeMap<(Address, u64), Hash32>,
    peers_seen: BTreeMap<Address, Instant>,
    pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)>,
    pending_votes: BTreeMap<u64, PendingQuorumRequest>,
    /// Pool spends this node collects committee votes for (`pool_spend_handlers.rs`).
    pending_pool_votes: BTreeMap<u64, PendingPoolSpend>,
    /// Pool spends, their certificates, this member's votes and seals' lists (`pool_spends.rs`).
    pool_book: PoolSpendBook,
    /// The protocol rules this release defines for the network, looked up by epoch.
    rules: RuleSchedule,
    saved_epoch_state: Option<EpochStateSnapshot>,
    /// How this node and its epoch's committee agree on each seal (`seal_agreement.rs`).
    seal: seal_agreement::SealAgreement,
    /// Every seal this node applied, with what proves it (`seal_chain.bin`).
    seal_chain: seal_chain_store::SealChainStore,
    /// Handovers to checkpoint seals heard and not yet certified (`handovers.rs`).
    handovers: handovers::HandoverGossip,
    /// Epoch 0's seed, where a chain of seals from a peer starts when this node holds none.
    epoch0_seed: Hash32,
    /// The ledger as it stood right after each of the last two seals this node applied, for
    /// joiners: a snapshot is served once the next seal's certificate attests its root.
    seal_snapshots: VecDeque<wan_sync::SealSnapshot>,
    /// Puts each pinned snapshot on disk, so a restarted node serves joiners at once.
    seal_snapshot_writer: seal_snapshot_store::SealSnapshotWriter,
    sessions: BTreeMap<SocketAddr, EstablishedPeer>,
    share_dag: EpochShareDag,
    share_meta: BTreeMap<Address, (PublicKey, PublicKey)>,
    standby_locked: bool,
    stealth_announcements: BTreeMap<Address, StealthAnnouncement>,
    stealth_directory: BTreeMap<Hash32, Vec<u8>>,
    stealth_id_requests: BTreeMap<Hash32, Instant>,
    stealth_memos: BTreeMap<Address, Vec<u8>>,
    swap_offers: BTreeMap<Hash32, (u64, Vec<u8>)>,
    /// Contract operations waiting for a seal, and the receipts of those that ran.
    contract_ops: contract_ops::ContractOps,
    /// While a seal's operations run: what the seal reserved of each stealth output and no
    /// claim has taken yet.
    sealed_stealth: Option<BTreeMap<Address, Amount>>,
    /// The payment and seal votes this validator is bound by.
    payment_guards: payment_guards::PaymentGuards,
    last_reserve_request: Option<Instant>,
    swarm_updater: crate::self_update::NodeSwarmUpdater,
    sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages>,
    unsettled_fee_bits: i64,
    validator_bundles: BTreeMap<Address, HybridKeyBundle>,
    verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)>,
    vote_cache: VerifiedVoteCache,
    vote_queue: Vec<QueuedVote>,
    vote_queue_since: Option<Instant>,
    wan_sync: InFlightWanSync,
}

/// Whether the event loop keeps going after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Stop,
    UpgradeRestart(PathBuf),
}

include!("mesh_node/mesh_component_lines.rs");

#[cfg(test)]
mod epoch_state_tests;
#[cfg(test)]
mod fee_conservation_tests;
#[cfg(test)]
mod frames_tests;
#[cfg(test)]
mod gossip_outbox_tests;
#[cfg(test)]
mod hostile_sync_tests;
#[cfg(test)]
mod key_tests;
#[cfg(test)]
mod miner_thread_tests;
#[cfg(test)]
mod paged_sync_tests;
#[cfg(test)]
mod payment_rejection_tests;
#[cfg(test)]
mod pool_spend_attack_tests;
#[cfg(test)]
mod pool_spend_tests;
#[cfg(test)]
mod reward_binding_tests;
#[cfg(test)]
mod seal_chain_store_tests;
#[cfg(test)]
mod seal_clock_tests;
#[cfg(test)]
mod seal_snapshot_store_tests;
#[cfg(test)]
mod share_work_tests;
#[cfg(test)]
mod stale_limit_rescue_tests;
#[cfg(test)]
mod stealth_page_tests;
#[cfg(test)]
mod supply_floor_tests;
#[cfg(test)]
mod sync_snapshot_tests;
#[cfg(test)]
mod tally_tests;
#[cfg(test)]
mod vote_tests;
