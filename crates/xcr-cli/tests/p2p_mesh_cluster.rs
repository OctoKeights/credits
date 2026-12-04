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

//! Stage-1 **True 4-Process Distributed P2P Mesh & Late-Joiner Catch-Up Integration Test**.
//!
//! Spawns **4 completely independent OS processes** (`Peer 1`, `Peer 2`, `Peer 3`, and late-joining
//! `Peer 4`), each with its own isolated `node_identity.bin`, its own `credit.wal`, and its own UDP
//! socket:
//! 1. `Peer 2` and `Peer 3` dial ONLY `--seed Peer1`, discover each other via Kademlia XOR DHT +
//!    Noise quadruple-DH encrypted handshakes, gossip Epoch-0 PoNC shares, and converge on the
//!    exact same Epoch-1 committee and `state_merkle_root`.
//! 2. `xcr-cli` registers Alice's `Pocket` on `Peer 2` (replicated across the encrypted mesh)
//!    and submits a **672-byte 64-bit Logarithmic Bulletproof `FastTransfer`** to `Peer 1`—which
//!    collects real cryptographic quorum votes from `Peer 2` and `Peer 3` over P2P UDP in 1 RTT!
//! 3. `Peer 4` boots up cold **after** Epoch 0 and **after** Alice's payment, dials `--seed Peer2`,
//!    catches up via `SyncRequest`/`SyncResponse`, verifies all PoNC shares + finalized commits into
//!    its own `credit.wal`, and reaches the **bit-identical 32-byte `state_merkle_root`** as Peers 1–3!

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

/// Serialises multi-process cluster tests within this binary so 4-vCPU CI runners only run
/// 3–4 CPU-mining `xcr-node` processes at once rather than 15 competing processes.
static CLUSTER_TEST_LOCK: Mutex<()> = Mutex::new(());

use xcr_cli::WalletFile;
use xcr_cli::{
    cli_burn_with_receipt, cli_get_balance, cli_get_status, cli_init_wallet,
    cli_send_bulletproof_payment, cli_shutdown_daemon, cli_verify_light_balance,
};
use xcr_net::NodeRpcResponse;

/// A real stealth address for a test merchant. Sends to arbitrary text are rejected now, so
/// tests pay an address someone could actually spend from.
fn merchant(tag: &str) -> String {
    let seed = xcr_crypto::domain_hash("XCR.TEST.MERCHANT.V1", &[tag.as_bytes()]).0;
    xcr_crypto::StealthKeypair::from_seed(&seed)
        .meta_address()
        .to_uri()
}
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_types::{Amount, EpochId, Hash32};

const ENV_PEER_DATADIR: &str = "XCR_TEST_MESH_DATADIR";
const ENV_PEER_SEED: &str = "XCR_TEST_MESH_SEED";
const ENV_PEER_MIN_QUORUM: &str = "XCR_TEST_MESH_MIN_QUORUM";
const ENV_PEER_EPOCH_MS: &str = "XCR_TEST_MESH_EPOCH_MS";
/// Epoch at which the peer's test rule schedule raises the minimum fee to `RAISED_MIN_FEE_BITS`.
const ENV_PEER_FEE_ACTIVATION: &str = "XCR_TEST_MESH_FEE_ACTIVATION_EPOCH";
const RAISED_MIN_FEE_BITS: u64 = 5_000;
/// Set to `devnet` to run the peer on the development network's profile (checkpoints every
/// eight epochs) instead of the practice network's.
const ENV_PEER_NETWORK: &str = "XCR_TEST_MESH_NETWORK";

struct RunningPeer {
    child: Option<Child>,
    _stdout_guard: Option<BufReader<ChildStdout>>,
    pub addr: SocketAddr,
}

impl RunningPeer {
    fn shutdown_and_wait(mut self) {
        let _ = cli_shutdown_daemon(self.addr);
        if let Some(mut c) = self.child.take() {
            let status = c.wait().expect("wait for peer process exit");
            assert!(status.success(), "peer process exited cleanly");
        }
    }
}

impl Drop for RunningPeer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_mesh_peer_with_epoch_ms(
    data_dir: &Path,
    seed: Option<SocketAddr>,
    min_quorum_peers: usize,
    epoch_ms: u64,
) -> RunningPeer {
    spawn_mesh_peer_full(data_dir, seed, min_quorum_peers, epoch_ms, None)
}

fn spawn_mesh_peer_full(
    data_dir: &Path,
    seed: Option<SocketAddr>,
    min_quorum_peers: usize,
    epoch_ms: u64,
    fee_activation_epoch: Option<u64>,
) -> RunningPeer {
    // A test activation must come after every real one in the network's table, and the
    // practice network's table has a real one ahead, so these peers run the devnet profile.
    let envs: Vec<(&str, String)> = fee_activation_epoch
        .map(|e| {
            [
                (ENV_PEER_FEE_ACTIVATION, e.to_string()),
                (ENV_PEER_NETWORK, "devnet".to_owned()),
            ]
        })
        .into_iter()
        .flatten()
        .collect();
    spawn_mesh_peer_env(data_dir, seed, min_quorum_peers, epoch_ms, &envs)
}

fn spawn_mesh_peer_env(
    data_dir: &Path,
    seed: Option<SocketAddr>,
    min_quorum_peers: usize,
    epoch_ms: u64,
    envs: &[(&str, String)],
) -> RunningPeer {
    let exe = env::current_exe().expect("locate test binary");
    let mut cmd = Command::new(exe);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.arg("--exact")
        .arg("four_process_encrypted_p2p_mesh_quorum_and_late_joiner_sync")
        .arg("--nocapture")
        .env(ENV_PEER_DATADIR, data_dir.as_os_str())
        .env(ENV_PEER_MIN_QUORUM, min_quorum_peers.to_string())
        .env(ENV_PEER_EPOCH_MS, epoch_ms.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    if let Some(seed_addr) = seed {
        cmd.env(ENV_PEER_SEED, seed_addr.to_string());
    }

    let mut child = cmd.spawn().expect("spawn mesh peer OS process");
    let stdout = child.stdout.take().expect("capture peer stdout");
    let mut peer = RunningPeer {
        child: Some(child),
        _stdout_guard: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read peer READY line");
        assert!(n > 0, "mesh peer exited before READY");
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            let addr_str = rest.split_whitespace().next().expect("extract bind addr");
            peer.addr = addr_str.parse().expect("parse bind SocketAddr");
            peer._stdout_guard = Some(reader);
            return peer;
        }
    }
}

/// The epoch length of the clusters whose tests create accounts: an account exists from the
/// seal after it is asked for, so the epochs are kept short.
const SHORT_EPOCH_MS: u64 = 2_000;

/// Waits until every node is past Epoch 0, so each has a committee and takes operations.
fn wait_past_genesis(nodes: &[SocketAddr]) {
    let deadline = Instant::now() + Duration::from_secs(20);
    for &node in nodes {
        loop {
            if let Ok(NodeRpcResponse::Status { epoch, .. }) = cli_get_status(node)
                && epoch >= EpochId(1)
            {
                break;
            }
            assert!(Instant::now() < deadline, "node {node} is still at Epoch 0");
            thread::sleep(Duration::from_millis(40));
        }
    }
}

/// Waits until every node reports the same epoch, `expected_txs` finalized payments and the
/// same state root, and returns that root. The nodes keep sealing epochs meanwhile, so they
/// are asked again until one round of answers agrees.
fn wait_for_agreement(nodes: &[SocketAddr], expected_txs: u64) -> Hash32 {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let states: Vec<(EpochId, u64, Hash32)> = nodes
            .iter()
            .filter_map(|&node| match cli_get_status(node) {
                Ok(NodeRpcResponse::Status {
                    epoch,
                    finalized_tx_count,
                    state_root,
                    ..
                }) => Some((epoch, finalized_tx_count, state_root)),
                _ => None,
            })
            .collect();
        if states.len() == nodes.len()
            && states.iter().all(|state| *state == states[0])
            && states[0].1 == expected_txs
        {
            return states[0].2;
        }
        assert!(
            Instant::now() < deadline,
            "the nodes did not agree on {expected_txs} payments and one state root: {states:?}"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn four_process_encrypted_p2p_mesh_quorum_and_late_joiner_sync() {
    // The peers here run the practice network's profile, so the CLI uses the wallets' keys
    // for it (as each peer does for its miner.wallet).
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);
    // Child OS process entry point when spawned as an isolated P2P mesh peer:
    if let Ok(dir_str) = env::var(ENV_PEER_DATADIR) {
        let seed_peers = env::var(ENV_PEER_SEED)
            .ok()
            .map(|s| vec![s.parse::<SocketAddr>().expect("valid seed addr")])
            .unwrap_or_default();
        let min_quorum_peers: usize = env::var(ENV_PEER_MIN_QUORUM)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3);
        let epoch_ms: u64 = env::var(ENV_PEER_EPOCH_MS)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60_000);
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let network = if env::var(ENV_PEER_NETWORK).is_ok_and(|v| v == "devnet") {
            xcr_node::NetworkProfile::LocalDevnet
        } else {
            xcr_node::NetworkProfile::TestnetBeta
        };
        let rules = env::var(ENV_PEER_FEE_ACTIVATION)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|at| {
                xcr_node::RuleSchedule::for_network(network)
                    .with_local_test_activation(EpochId(at), |r| {
                        r.min_base_fee_bits = RAISED_MIN_FEE_BITS;
                    })
                    .expect("test activation")
            });
        run_mesh_peer(MeshPeerConfig {
            network,
            bind_addr,
            data_dir: PathBuf::from(dir_str),
            seed_peers,
            min_quorum_peers,
            epoch_interval: Duration::from_millis(epoch_ms),
            rules,
        })
        .expect("run mesh peer process");
        return;
    }

    let _cluster_guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);

    let mut base_dir = env::temp_dir();
    base_dir.push(format!("xcr_stage1_mesh_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // 1. Boot 3 completely separate P2P validator processes (Peer 2 & Peer 3 only know Peer 1!):
    let spawn = |name: &str, seed| {
        spawn_mesh_peer_with_epoch_ms(&base_dir.join(name), seed, 3, SHORT_EPOCH_MS)
    };
    let peer1 = spawn("peer1", None);
    let peer2 = spawn("peer2", Some(peer1.addr));
    let peer3 = spawn("peer3", Some(peer1.addr));
    let trio = [peer1.addr, peer2.addr, peer3.addr];

    // Wait for all 3 independent processes to complete Noise X25519 handshakes, DHT discovery,
    // Epoch-0 PoNC Share-DAG gossip, and Epoch-1 committee election:
    wait_past_genesis(&trio);
    wait_for_agreement(&trio, 0);

    // 2. Register Alice's `Spending Pocket` on Peer 2. The Pocket exists from the next seal,
    // on every node at once.
    let wallet_path = base_dir.join("alice_mesh.wallet");
    let (alice_addr, _) =
        cli_init_wallet(&WalletFile::new(&wallet_path), [0x7a; 32], peer2.addr).unwrap();

    // Peer 1 and Peer 3 have it as soon as they have applied that seal:
    for (label, target_peer) in [("Peer 1", peer1.addr), ("Peer 3", peer3.addr)] {
        let pocket_deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Ok((_, NodeRpcResponse::PocketInfo { found: true, .. })) =
                cli_get_balance(&WalletFile::new(&wallet_path), target_peer)
            {
                break;
            }
            assert!(
                Instant::now() < pocket_deadline,
                "the Pocket did not reach {label}"
            );
            thread::sleep(Duration::from_millis(30));
        }
    }

    // 3. Submit a 672-byte 64-bit Bulletproof `FastTransfer` to Peer 1 -> co-signed across Peer 1, 2, 3!
    let pay_receipt = cli_send_bulletproof_payment(
        &WalletFile::new(&wallet_path),
        merchant("global-merchant-tokyo").as_bytes(),
        Amount::from_chips(750).unwrap(), // 7.500000 XCR
        Amount::from_bits(1_000),         // 0.001000 XCR micro-fee (700 worker / 300 burned)
        peer1.addr,
    )
    .unwrap();

    let NodeRpcResponse::FastPayReceipt {
        accepted,
        fee_worker,
        fee_burned,
        message,
        ..
    } = pay_receipt
    else {
        panic!("expected FastPayReceipt from Peer 1");
    };
    assert!(
        accepted,
        "distributed P2P quorum rejected 672B Bulletproof payment: {message}"
    );
    assert_eq!(fee_worker, Amount::from_bits(700));
    assert_eq!(fee_burned, Amount::from_bits(150)); // 700 worker / 150 endurance / 150 burned

    // Verify Peer 2 and Peer 3 independently committed `FinalityCommit` to their own WALs:
    // all three hold the payment and the same state.
    wait_for_agreement(&trio, 1);

    // 4. Boot Late-Joining Laptop `Peer 4` pointed ONLY at `Peer 2` — verify full catch-up sync!
    let peer4 = spawn("peer4", Some(peer2.addr));
    wait_for_agreement(&[peer1.addr, peer2.addr, peer3.addr, peer4.addr], 1);

    let (queried_addr, bal_on_peer4) =
        cli_get_balance(&WalletFile::new(&wallet_path), peer4.addr).unwrap();
    assert_eq!(queried_addr, alice_addr);
    assert_eq!(
        bal_on_peer4,
        NodeRpcResponse::PocketInfo {
            found: true,
            balance: Amount::from_bits(12_499_000), // 20.000000 - 7.500000 - 0.001000 XCR
            nonce: 1,
            daily_limit: xcr_types::DEFAULT_POCKET_DAILY_LIMIT,
        }
    );

    // Trustlessly verify Alice's balance on late-joining Peer 4 via compact Merkle inclusion proof:
    let (verified_addr, verified_bal, verified_nonce, proof_len, _) =
        cli_verify_light_balance(&WalletFile::new(&wallet_path), peer4.addr).unwrap();
    assert_eq!(verified_addr, alice_addr);
    assert_eq!(verified_bal, Amount::from_bits(12_499_000));
    assert_eq!(verified_nonce, 1);
    assert!(proof_len < 256);

    // Cleanly shut down all 4 independent OS node processes:
    peer4.shutdown_and_wait();
    peer3.shutdown_and_wait();
    peer2.shutdown_and_wait();
    peer1.shutdown_and_wait();

    let _ = fs::remove_dir_all(&base_dir);
}

/// Every peer runs a rule schedule that raises the minimum fee at `ACTIVATE_AT`: the same
/// low-fee payment finalizes before that epoch and is refused after it, while a payment that
/// meets the new minimum still finalizes (`docs/UPGRADES.md`, fixed-epoch activation).
#[test]
fn scheduled_rule_change_activates_at_its_epoch_across_the_mesh() {
    if env::var(ENV_PEER_DATADIR).is_ok() {
        return;
    }
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // The peers here run the devnet profile (`spawn_mesh_peer_full`), so the CLI uses the
    // wallets' keys for it (as each peer does for its miner.wallet).
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    const ACTIVATE_AT: u64 = 18;

    let mut base_dir = env::temp_dir();
    base_dir.push(format!("xcr_rule_activation_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let spawn = |name: &str, seed: Option<SocketAddr>| {
        spawn_mesh_peer_full(&base_dir.join(name), seed, 3, 1_000, Some(ACTIVATE_AT))
    };
    let peer1 = spawn("peer1", None);
    let peer2 = spawn("peer2", Some(peer1.addr));
    let peer3 = spawn("peer3", Some(peer1.addr));
    let epoch_of = |addr: SocketAddr| match cli_get_status(addr) {
        Ok(NodeRpcResponse::Status { epoch, .. }) => epoch.0,
        _ => 0,
    };
    let wait_all_reach = |target: u64, secs: u64| {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while [peer1.addr, peer2.addr, peer3.addr]
            .iter()
            .any(|&a| epoch_of(a) < target)
        {
            assert!(
                Instant::now() < deadline,
                "mesh did not reach epoch {target}"
            );
            thread::sleep(Duration::from_millis(50));
        }
    };
    wait_all_reach(1, 20);

    let wallet_path = base_dir.join("alice_rules.wallet");
    cli_init_wallet(&WalletFile::new(&wallet_path), [0x5c; 32], peer2.addr).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !matches!(
        cli_get_balance(&WalletFile::new(&wallet_path), peer1.addr),
        Ok((_, NodeRpcResponse::PocketInfo { found: true, .. }))
    ) {
        assert!(
            Instant::now() < deadline,
            "registration did not reach Peer 1"
        );
        thread::sleep(Duration::from_millis(30));
    }
    let pay = |fee_bits: u64, tag: &str| {
        cli_send_bulletproof_payment(
            &WalletFile::new(&wallet_path),
            merchant(tag).as_bytes(),
            Amount::from_chips(10).unwrap(),
            Amount::from_bits(fee_bits),
            peer1.addr,
        )
    };
    let accepted = |r: &std::io::Result<NodeRpcResponse>| {
        matches!(
            r,
            Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. })
        )
    };

    // Before the activation epoch: the genesis minimum (10 bits) applies.
    assert!(
        epoch_of(peer1.addr) + 3 < ACTIVATE_AT,
        "test setup too slow: the activation epoch is too close to check the old rule"
    );
    let before = pay(1_000, "before-activation");
    assert!(
        accepted(&before),
        "low fee refused before activation: {before:?}"
    );

    // From the activation epoch on, every peer enforces the raised minimum.
    wait_all_reach(ACTIVATE_AT + 1, 90);
    let after_low = pay(1_000, "after-activation-low");
    assert!(
        !accepted(&after_low),
        "a fee below the new minimum was accepted after activation: {after_low:?}"
    );
    let after_ok = pay(RAISED_MIN_FEE_BITS, "after-activation-ok");
    assert!(
        accepted(&after_ok),
        "a fee meeting the new minimum was refused: {after_ok:?}"
    );

    peer3.shutdown_and_wait();
    peer2.shutdown_and_wait();
    peer1.shutdown_and_wait();
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn continuous_multi_epoch_mining_miner_wallet_spend_and_1200b_mtu_wan_sync() {
    if env::var(ENV_PEER_DATADIR).is_ok() {
        return;
    }
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // The peers here run the practice network's profile, so the CLI uses the wallets' keys
    // for it (as each peer does for its miner.wallet).
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);

    let mut base_dir = env::temp_dir();
    base_dir.push(format!("xcr_multiepoch_mtu_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // 1. Boot 3 peers with fast 700ms continuous epochs (`Epoch 0 -> 1 -> 2 -> 3...`):
    let p1_dir = base_dir.join("peer1");
    let p2_dir = base_dir.join("peer2");
    let p3_dir = base_dir.join("peer3");
    let peer1 = spawn_mesh_peer_with_epoch_ms(&p1_dir, None, 3, 700);
    let peer2 = spawn_mesh_peer_with_epoch_ms(&p2_dir, Some(peer1.addr), 3, 700);
    let peer3 = spawn_mesh_peer_with_epoch_ms(&p3_dir, Some(peer1.addr), 3, 700);

    // Wait until the cluster autonomously advances past Epoch 3 (>= 300 XCR earned across 3 epochs!):
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let (
            Ok(NodeRpcResponse::Status {
                epoch: e1,
                circulating_supply: sup1,
                ..
            }),
            Ok(NodeRpcResponse::Status { epoch: e2, .. }),
            Ok(NodeRpcResponse::Status { epoch: e3, .. }),
        ) = (
            cli_get_status(peer1.addr),
            cli_get_status(peer2.addr),
            cli_get_status(peer3.addr),
        ) && e1.0 >= 3
            && e2.0 >= 3
            && e3.0 >= 3
            && sup1 >= Amount::from_credits(300).unwrap()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "cluster did not advance past Epoch 3 within timeout"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // 2. Verify Peer 1..3 auto-generated `miner.wallet`s earned exact conserved PoNC rewards
    //    (scaling with share difficulty) and Peer 1 can spend them directly via 1-RTT FastTransfer:
    let miner1_wallet = p1_dir.join("miner.wallet");
    let miner2_wallet = p2_dir.join("miner.wallet");
    let miner3_wallet = p3_dir.join("miner.wallet");
    assert!(miner1_wallet.exists());
    let (
        _,
        NodeRpcResponse::PocketInfo {
            found: true,
            balance: b1,
            ..
        },
    ) = cli_get_balance(&WalletFile::new(&miner1_wallet), peer1.addr).unwrap()
    else {
        panic!("expected funded miner1.wallet Pocket");
    };
    let (
        _,
        NodeRpcResponse::PocketInfo {
            found: true,
            balance: b2,
            ..
        },
    ) = cli_get_balance(&WalletFile::new(&miner2_wallet), peer1.addr).unwrap()
    else {
        panic!("expected funded miner2.wallet Pocket");
    };
    let (
        _,
        NodeRpcResponse::PocketInfo {
            found: true,
            balance: b3,
            ..
        },
    ) = cli_get_balance(&WalletFile::new(&miner3_wallet), peer1.addr).unwrap()
    else {
        panic!("expected funded miner3.wallet Pocket");
    };
    let total_mined = b1.saturating_add(b2).saturating_add(b3);
    assert!(total_mined >= Amount::from_credits(300).unwrap());
    assert!(b1 >= Amount::from_credits(20).unwrap());

    let pay_resp = cli_send_bulletproof_payment(
        &WalletFile::new(&miner1_wallet),
        merchant("coffee-earned-by-cpu").as_bytes(),
        Amount::from_credits(15).unwrap(),
        Amount::from_bits(1_000),
        peer1.addr,
    )
    .unwrap();
    assert!(matches!(
        pay_resp,
        NodeRpcResponse::FastPayReceipt { accepted: true, .. }
    ));

    // 3. Register 80 additional accounts (> 9,000 bytes of state — ~8x larger than 1,200B WAN MTU)
    //    so late-joining Peer 4 must stream state across ~10+ MTU-bounded encrypted sync chunks:
    for idx in 0u8..80 {
        let w_path = base_dir.join(format!("acct_{idx}.wallet"));
        let mut seed = [0u8; 32];
        seed[0] = idx;
        seed[1] = 0x5a;
        let _ = cli_init_wallet(&WalletFile::new(&w_path), seed, peer1.addr).unwrap();
    }

    // Publish miner1's stealth address before Peer 4 exists, so Peer 4 never sees the gossip.
    let miner1_code =
        xcr_cli::cli_publish_stealth_address(&WalletFile::new(&miner1_wallet), peer1.addr).unwrap();

    // Pause further epoch rotation on late-joiner by giving Peer 4 a 60s interval and syncing from Peer 1:
    let peer4 = spawn_mesh_peer_with_epoch_ms(&base_dir.join("peer4"), Some(peer1.addr), 3, 60_000);
    let sync_deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let (
            Ok(NodeRpcResponse::Status {
                epoch: e1,
                state_root: r1,
                ..
            }),
            Ok(NodeRpcResponse::Status {
                epoch: e4,
                state_root: r4,
                ..
            }),
        ) = (cli_get_status(peer1.addr), cli_get_status(peer4.addr))
            && e4 >= EpochId(3)
            && e1 == e4
            && r1 == r4
        {
            break;
        }
        assert!(
            Instant::now() < sync_deadline,
            "Peer 4 did not complete multi-page <1,200B WAN sync with Peer 1"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // Verify the 80th account synced cleanly onto Peer 4 across the paged <1,200B chunks:
    let last_wallet = base_dir.join("acct_79.wallet");
    let (_, bal_79) = cli_get_balance(&WalletFile::new(&last_wallet), peer4.addr).unwrap();
    assert!(matches!(
        bal_79,
        NodeRpcResponse::PocketInfo { found: true, .. }
    ));

    // Peer 4 doesn't have miner1's published address; on the miss it asks its peers, and the
    // wallet's retry finds it. The result is the address the short code names.
    let found = xcr_cli::lookup_onchain_handle(&miner1_code, peer4.addr).unwrap();
    let xcr_sdk::HandleLookup::Found { stealth_uri } = found else {
        panic!("late joiner couldn't fetch a published stealth address from its peers");
    };
    let fetched = xcr_crypto::StealthMetaAddress::from_uri(&stealth_uri).unwrap();
    assert_eq!(fetched.short_code(), miner1_code);

    // miner1 is a hybrid account whose first spend (above, via Peer 1) published its key bundle.
    // Its second spend carries no bundle, so Peer 4 can only accept it with the bundle it received
    // through WAN sync (docs/QUANTUM_READINESS.md item 6), carried by transport fragmentation.
    let second_spend = cli_send_bulletproof_payment(
        &WalletFile::new(&miner1_wallet),
        merchant("second-coffee-via-late-joiner").as_bytes(),
        Amount::from_credits(1).unwrap(),
        Amount::from_bits(1_000),
        peer4.addr,
    )
    .unwrap();
    assert!(
        matches!(
            second_spend,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "late joiner rejected a bundle-less hybrid spend: {second_spend:?}"
    );

    peer4.shutdown_and_wait();
    peer3.shutdown_and_wait();
    peer2.shutdown_and_wait();
    peer1.shutdown_and_wait();

    // Validators' lifetime reward tallies reached the late joiner too. It applies the epochs
    // settled after it joined from gossip, so it only has the earlier ones if sync carried them.
    let p1 = xcr_storage::PersistentLedger::open(p1_dir.join("credit.wal")).unwrap();
    let p4 =
        xcr_storage::PersistentLedger::open(base_dir.join("peer4").join("credit.wal")).unwrap();
    assert!(
        !p4.miner_balances.is_empty(),
        "late joiner has no miner reward tallies"
    );
    if p4.latest_epoch == p1.latest_epoch {
        assert_eq!(
            p4.miner_balances, p1.miner_balances,
            "late joiner missed the reward tallies from before it joined"
        );
    } else {
        // Peer 1 settled one more epoch after Peer 4 stopped: Peer 4 can only be behind.
        for (addr, amount) in &p4.miner_balances {
            assert!(
                p1.miner_balances.get(addr).is_some_and(|a| a >= amount),
                "{addr} tally"
            );
        }
    }
    drop((p1, p4));
    let _ = fs::remove_dir_all(&base_dir);
}

/// A node that joins while payments keep finalising must still end with exactly the same
/// state as its peers. The peer it syncs from changes state between the joiner's page
/// requests, so every page has to come from one pinned snapshot: before that fix, pages from
/// different snapshots could skip or repeat accounts.
#[test]
fn late_joiner_syncs_correctly_while_payments_keep_finalising() {
    if env::var(ENV_PEER_DATADIR).is_ok() {
        return;
    }
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // The peers here run the practice network's profile, so the CLI uses the wallets' keys
    // for it (as each peer does for its miner.wallet).
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    let mut base_dir = env::temp_dir();
    base_dir.push(format!("xcr_sync_under_load_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let spawn = |name: &str, seed| {
        spawn_mesh_peer_with_epoch_ms(&base_dir.join(name), seed, 3, SHORT_EPOCH_MS)
    };
    let peer1 = spawn("peer1", None);
    let peer2 = spawn("peer2", Some(peer1.addr));
    let peer3 = spawn("peer3", Some(peer1.addr));
    wait_past_genesis(&[peer1.addr, peer2.addr, peer3.addr]);

    // Enough accounts that catch-up takes many pages (each key bundle fills a page). They are
    // asked for together, so one seal creates them all.
    let wallets: Vec<PathBuf> = (0..48u8)
        .map(|i| base_dir.join(format!("w{i}.wallet")))
        .collect();
    let registrations: Vec<_> = wallets
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, path)| {
            let node = peer2.addr;
            thread::spawn(move || {
                xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);
                cli_init_wallet(&WalletFile::new(&path), [0x40 ^ i as u8; 32], node).unwrap();
            })
        })
        .collect();
    for registration in registrations {
        registration.join().unwrap();
    }
    // Wait until the registrations have reached the peer the joiner will sync from.
    let deadline = Instant::now() + Duration::from_secs(10);
    for w in &wallets {
        while !matches!(
            cli_get_balance(&WalletFile::new(w), peer2.addr),
            Ok((_, NodeRpcResponse::PocketInfo { found: true, .. }))
        ) {
            assert!(Instant::now() < deadline, "registrations did not settle");
            thread::sleep(Duration::from_millis(20));
        }
    }

    // Four wallets keep paying through Peer 1 while Peer 4 catches up from Peer 2.
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let payers: Vec<_> = wallets[..4]
        .iter()
        .cloned()
        .map(|wallet| {
            let (stop, sent, node) = (Arc::clone(&stop), Arc::clone(&sent), peer1.addr);
            thread::spawn(move || {
                let to = merchant("sync-under-load");
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) =
                        cli_send_bulletproof_payment(
                            &WalletFile::new(&wallet),
                            to.as_bytes(),
                            Amount::from_chips(1).unwrap(),
                            Amount::from_bits(1_000),
                            node,
                        )
                    {
                        sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();
    let before_join = Instant::now();
    while sent.load(Ordering::Relaxed) < 8 {
        assert!(
            before_join.elapsed() < Duration::from_secs(10),
            "payments are not finalising"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let peer4 = spawn("peer4", Some(peer2.addr));
    let sent_at_join = sent.load(Ordering::Relaxed);
    thread::sleep(Duration::from_millis(2_500));
    stop.store(true, Ordering::Relaxed);
    for p in payers {
        p.join().unwrap();
    }
    let total = sent.load(Ordering::Relaxed);
    assert!(
        total > sent_at_join + 4,
        "payments must keep finalising while the joiner syncs ({sent_at_join} -> {total})"
    );

    // Every node, the joiner included, ends with the same transactions and state root.
    wait_for_agreement(&[peer1.addr, peer2.addr, peer3.addr, peer4.addr], total);
    for w in &wallets {
        let on_p1 = cli_get_balance(&WalletFile::new(w), peer1.addr).unwrap().1;
        assert_eq!(
            cli_get_balance(&WalletFile::new(w), peer4.addr).unwrap().1,
            on_p1
        );
    }

    peer4.shutdown_and_wait();
    peer3.shutdown_and_wait();
    peer2.shutdown_and_wait();
    peer1.shutdown_and_wait();
    let _ = fs::remove_dir_all(&base_dir);
}

/// A Pocket's owner tries to spend one balance twice at the same moment: an instant payment
/// through one node and a contract operation (a burn) through another, each of which the
/// Pocket can afford alone but not together. Whatever the timing, at most one of the two takes
/// the money, and every node ends with the same ledger (`docs/CONSENSUS_PONC.md` §4.2.2).
#[test]
fn a_payment_and_an_operation_never_both_spend_the_same_balance() {
    if env::var(ENV_PEER_DATADIR).is_ok() {
        return;
    }
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);

    let mut base_dir = env::temp_dir();
    base_dir.push(format!("xcr_pay_vs_op_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let spawn = |name: &str, seed| {
        spawn_mesh_peer_with_epoch_ms(&base_dir.join(name), seed, 3, SHORT_EPOCH_MS)
    };
    let peer1 = spawn("peer1", None);
    let peer2 = spawn("peer2", Some(peer1.addr));
    let peer3 = spawn("peer3", Some(peer1.addr));
    let nodes = [peer1.addr, peer2.addr, peer3.addr];
    wait_past_genesis(&nodes);

    // Each wallet starts with 20 credits.
    const WALLETS: u8 = 8;
    let wallets: Vec<PathBuf> = (0..WALLETS)
        .map(|i| base_dir.join(format!("w{i}.wallet")))
        .collect();
    let registrations: Vec<_> = wallets
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, path)| {
            let node = peer1.addr;
            thread::spawn(move || {
                xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);
                cli_init_wallet(&WalletFile::new(&path), [0x90 ^ i as u8; 32], node).unwrap();
            })
        })
        .collect();
    for registration in registrations {
        registration.join().unwrap();
    }
    let balance_on = |wallet: &PathBuf, node: SocketAddr| match cli_get_balance(
        &WalletFile::new(wallet),
        node,
    ) {
        Ok((
            _,
            NodeRpcResponse::PocketInfo {
                found: true,
                balance,
                ..
            },
        )) => Some(balance),
        _ => None,
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    for wallet in &wallets {
        for &node in &nodes {
            while balance_on(wallet, node) != Some(Amount::from_credits(20).unwrap()) {
                assert!(Instant::now() < deadline, "registrations did not settle");
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    // Twelve credits each way: either fits in twenty, both do not. The wallets start at
    // different points of the epoch, so some races fall while a seal is being voted on.
    let spend = Amount::from_credits(12).unwrap();
    let fee = Amount::from_bits(1_000);
    let races: Vec<_> = wallets
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, wallet)| {
            let (pay_node, op_node) = (peer1.addr, peer2.addr);
            thread::spawn(move || {
                xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);
                thread::sleep(Duration::from_millis(
                    i as u64 * SHORT_EPOCH_MS / WALLETS as u64,
                ));
                let payer = wallet.clone();
                let payment = thread::spawn(move || {
                    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);
                    let to = merchant("pay-vs-op");
                    matches!(
                        cli_send_bulletproof_payment(
                            &WalletFile::new(&payer),
                            to.as_bytes(),
                            spend,
                            fee,
                            pay_node
                        ),
                        Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. })
                    )
                });
                let _ = cli_burn_with_receipt(
                    &WalletFile::new(&wallet),
                    None,
                    spend.bits(),
                    "race",
                    [i as u8; 16],
                    op_node,
                );
                payment.join().unwrap()
            })
        })
        .collect();
    let payments = races
        .into_iter()
        .map(|race| race.join().unwrap())
        .filter(|accepted| *accepted)
        .count() as u64;

    // Let any operation still waiting for a seal run, then compare the nodes.
    thread::sleep(Duration::from_millis(3 * SHORT_EPOCH_MS));
    wait_for_agreement(&nodes, payments);
    let one_spend_at_most = Amount::from_credits(20 - 12 - 1).unwrap();
    for wallet in &wallets {
        let balance = balance_on(wallet, peer1.addr).expect("the Pocket exists");
        assert!(
            balance > one_spend_at_most,
            "a Pocket of 20 credits was debited twice: {} left",
            balance.format_symbolic()
        );
        for &node in &nodes[1..] {
            assert_eq!(balance_on(wallet, node), Some(balance));
        }
    }

    peer3.shutdown_and_wait();
    peer2.shutdown_and_wait();
    peer1.shutdown_and_wait();
    let _ = fs::remove_dir_all(&base_dir);
}

fn epoch_and_supply(node_addr: SocketAddr) -> Option<(EpochId, Amount)> {
    match cli_get_status(node_addr) {
        Ok(NodeRpcResponse::Status {
            epoch,
            circulating_supply,
            ..
        }) => Some((epoch, circulating_supply)),
        _ => None,
    }
}

/// Waits until every peer has reached `epoch`, at most `within`. A failure lists the epoch
/// each peer is at, so it shows which node fell behind.
fn wait_until_all_reach(peers: &[&RunningPeer], epoch: u64, within: Duration, what: &str) {
    let deadline = Instant::now() + within;
    loop {
        let epochs: Vec<Option<u64>> = peers
            .iter()
            .map(|p| epoch_and_supply(p.addr).map(|(e, _)| e.0))
            .collect();
        if epochs.iter().all(|e| e.is_some_and(|e| e >= epoch)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the peers are at epochs {epochs:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// An epoch is sealed only by its committee's quorum. When half of a four-member committee
/// goes offline, the two members left do not step down to a smaller quorum and seal alone,
/// however long they wait: no epoch closes and nothing is minted. Restarted meanwhile, they
/// still serve a joiner the network's state from the snapshots they kept on disk. Once the
/// members are back, the committee seals again.
#[test]
fn a_committee_without_its_quorum_seals_nothing_until_its_members_return() {
    if env::var(ENV_PEER_DATADIR).is_ok() {
        return;
    }
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::TestnetBeta);

    let mut base_dir = env::temp_dir();
    base_dir.push(format!("xcr_quorum_loss_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();
    let dirs: Vec<PathBuf> = (1..=4).map(|i| base_dir.join(format!("peer{i}"))).collect();

    const EPOCH_MS: u64 = 700;
    let peer1 = spawn_mesh_peer_with_epoch_ms(&dirs[0], None, 3, EPOCH_MS);
    let peer2 = spawn_mesh_peer_with_epoch_ms(&dirs[1], Some(peer1.addr), 3, EPOCH_MS);
    let peer3 = spawn_mesh_peer_with_epoch_ms(&dirs[2], Some(peer1.addr), 3, EPOCH_MS);
    let peer4 = spawn_mesh_peer_with_epoch_ms(&dirs[3], Some(peer1.addr), 3, EPOCH_MS);
    // A few epochs with all four mining, so all four sit on the committee.
    wait_until_all_reach(
        &[&peer1, &peer2, &peer3, &peer4],
        5,
        Duration::from_secs(40),
        "the four-node cluster did not reach Epoch 5",
    );

    // Half the committee disappears.
    drop(peer3);
    drop(peer4);
    // A seal the committee had already decided may still be on its way to the survivors.
    thread::sleep(Duration::from_millis(2 * EPOCH_MS));
    let (e1, supply) = epoch_and_supply(peer1.addr).expect("peer1 answers");
    let (e2, _) = epoch_and_supply(peer2.addr).expect("peer2 answers");
    let stalled_at = e1.max(e2);

    // Ten epoch lengths: far longer than any wait after which survivors used to seal alone.
    let until = Instant::now() + Duration::from_millis(10 * EPOCH_MS);
    while Instant::now() < until {
        for peer in [&peer1, &peer2] {
            let (epoch, _) = epoch_and_supply(peer.addr).expect("survivor answers");
            assert!(
                epoch <= stalled_at,
                "two of four committee members sealed epoch {} by themselves",
                stalled_at.0
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
    let (_, supply_after) = epoch_and_supply(peer1.addr).expect("peer1 answers");
    if e1 == stalled_at {
        assert_eq!(
            supply_after, supply,
            "nothing is minted while no epoch closes"
        );
    }

    // Both survivors restart while nothing seals. They come back with the snapshots they
    // pinned on disk, so a node joining now adopts the network's state from them at once: the
    // snapshot taken after the last seal whose successor's certificate attests it.
    peer2.shutdown_and_wait();
    peer1.shutdown_and_wait();
    let peer1 = spawn_mesh_peer_with_epoch_ms(&dirs[0], None, 3, EPOCH_MS);
    let peer2 = spawn_mesh_peer_with_epoch_ms(&dirs[1], Some(peer1.addr), 3, EPOCH_MS);
    let joiner_dir = base_dir.join("peer5");
    let peer5 = spawn_mesh_peer_with_epoch_ms(&joiner_dir, Some(peer1.addr), 3, EPOCH_MS);
    wait_until_all_reach(
        &[&peer5],
        stalled_at.0 - 1,
        Duration::from_secs(20),
        "a joiner got no snapshot from restarted nodes",
    );
    for peer in [&peer1, &peer2] {
        let (epoch, _) = epoch_and_supply(peer.addr).expect("survivor answers");
        assert!(epoch <= stalled_at, "the restarted survivors sealed alone");
    }

    // The missing members come back with the keys and votes they had, and sealing resumes.
    let peer3 = spawn_mesh_peer_with_epoch_ms(&dirs[2], Some(peer1.addr), 3, EPOCH_MS);
    let peer4 = spawn_mesh_peer_with_epoch_ms(&dirs[3], Some(peer1.addr), 3, EPOCH_MS);
    wait_until_all_reach(
        &[&peer1, &peer2, &peer3, &peer4, &peer5],
        stalled_at.0 + 3,
        Duration::from_secs(60),
        "the committee did not seal again after its members returned",
    );

    for peer in [peer1, peer2, peer3, peer4, peer5] {
        peer.shutdown_and_wait();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// The epochs of the seals a node keeps in `seal_chain.bin`, read from the file: each record
/// is `length (4) ‖ body ‖ check (32)`, and a seal's body is `1 ‖ item tag ‖ header`, whose
/// first field is the epoch.
fn kept_seal_epochs(data_dir: &Path) -> Vec<u64> {
    let bytes = fs::read(data_dir.join("seal_chain.bin")).unwrap_or_default();
    let mut epochs = Vec::new();
    let mut pos = 8;
    while pos + 4 <= bytes.len() {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        let body = &bytes[pos + 4..pos + 4 + len];
        if body[0] == 1 {
            epochs.push(u64::from_le_bytes(body[2..10].try_into().unwrap()));
        }
        pos += 4 + len + 32;
    }
    epochs
}

/// Every eight epochs on the development network, the committee the previous checkpoint
/// elected hands over to the new checkpoint seal. The nodes then keep only the checkpoints and
/// the latest seals, and a node joining late checks one link per checkpoint instead of every
/// seal since Epoch 0, and still adopts the network's state.
#[test]
fn checkpoint_handovers_bound_the_chain_nodes_keep_and_joiners_check() {
    if env::var(ENV_PEER_DATADIR).is_ok() {
        return;
    }
    let _cluster_guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut base_dir = env::temp_dir();
    base_dir.push(format!("xcr_checkpoints_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    const EPOCH_MS: u64 = 400;
    let devnet = [(ENV_PEER_NETWORK, "devnet".to_owned())];
    let spawn =
        |name: &str, seed| spawn_mesh_peer_env(&base_dir.join(name), seed, 3, EPOCH_MS, &devnet);
    let peer1 = spawn("peer1", None);
    let peer2 = spawn("peer2", Some(peer1.addr));
    let peer3 = spawn("peer3", Some(peer1.addr));
    wait_until_all_reach(
        &[&peer1, &peer2, &peer3],
        30,
        Duration::from_secs(120),
        "the cluster did not reach Epoch 30",
    );
    // Checkpoints 8, 16 and 24 are handed over: the seals between them are gone.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let kept = kept_seal_epochs(&base_dir.join("peer1"));
        if [8, 16, 24].iter().all(|c| kept.contains(c))
            && !kept.iter().any(|e| (1..24).contains(e) && e % 8 != 0)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the node still keeps the seals between handed-over checkpoints: {kept:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }

    let peer4 = spawn("peer4", Some(peer2.addr));
    let (reached, _) = epoch_and_supply(peer2.addr).expect("peer2 answers");
    wait_until_all_reach(
        &[&peer1, &peer2, &peer3, &peer4],
        reached.0 + 2,
        Duration::from_secs(60),
        "the late joiner did not catch up through the checkpoints",
    );
    wait_for_agreement(&[peer1.addr, peer2.addr, peer3.addr, peer4.addr], 0);
    let joined = kept_seal_epochs(&base_dir.join("peer4"));
    assert!(
        !joined.iter().any(|e| (1..24).contains(e) && e % 8 != 0),
        "the joiner was sent seals between handed-over checkpoints: {joined:?}"
    );

    for peer in [peer1, peer2, peer3, peer4] {
        peer.shutdown_and_wait();
    }
    let _ = fs::remove_dir_all(&base_dir);
}
