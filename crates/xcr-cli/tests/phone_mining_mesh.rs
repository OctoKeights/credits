// SPDX-License-Identifier: Apache-2.0

//! **Phone mining against real node processes.**
//!
//! Two independent node processes run the practice network with fast epochs. A "phone" (a
//! wallet key with no node of its own) fetches mining jobs from one node and hands it earn-only
//! shares. The test checks that the phone's own Pocket is paid, that epochs keep sealing while
//! it mines (a phone is never a committee member or seal coordinator), and that a node refuses
//! work that doesn't meet the difficulty or belongs to an epoch that has ended.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_cli::cli_get_status;
use xcr_cli::phone_mining::{
    EarnOnlyMiner, MinerSettings, fetch_mining_job, submit_earn_only_share,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_types::{Amount, EpochId};

const ENV_PEER_DATADIR: &str = "XCR_TEST_PHONE_MINING_DATADIR";
const ENV_PEER_SEED: &str = "XCR_TEST_PHONE_MINING_SEED";

struct RunningPeer {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for RunningPeer {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_peer(data_dir: &Path, seed: Option<SocketAddr>) -> RunningPeer {
    let mut cmd = Command::new(env::current_exe().expect("test binary"));
    cmd.arg("--exact")
        .arg("a_phone_earns_through_a_node_without_ever_voting")
        .arg("--nocapture")
        .env(ENV_PEER_DATADIR, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(s) = seed {
        cmd.env(ENV_PEER_SEED, s.to_string());
    }
    let mut child = cmd.spawn().expect("spawn node process");
    let stdout = child.stdout.take().expect("node stdout");
    // Held from here on, so the process is killed and waited for even if startup fails.
    let mut peer = RunningPeer {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).expect("read READY") > 0,
            "node exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            peer.addr = rest
                .split_whitespace()
                .next()
                .expect("bind address")
                .parse()
                .expect("socket address");
            peer._stdout = Some(reader);
            return peer;
        }
    }
}

fn epoch_of(node: SocketAddr) -> Option<EpochId> {
    match cli_get_status(node) {
        Ok(NodeRpcResponse::Status { epoch, .. }) => Some(epoch),
        _ => None,
    }
}

fn pocket_balance(node: SocketAddr, address: xcr_types::Address) -> Amount {
    match rpc_call(
        node,
        &NodeRpcRequest::GetPocket { address },
        Duration::from_secs(2),
    ) {
        Ok(NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        }) => balance,
        _ => Amount::ZERO,
    }
}

#[test]
fn a_phone_earns_through_a_node_without_ever_voting() {
    // Child process: run one node.
    if let Ok(dir) = env::var(ENV_PEER_DATADIR) {
        let seed_peers = env::var(ENV_PEER_SEED)
            .ok()
            .map(|s| vec![s.parse().expect("seed address")])
            .unwrap_or_default();
        run_mesh_peer(MeshPeerConfig {
            network: xcr_node::NetworkProfile::TestnetBeta,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: PathBuf::from(dir),
            seed_peers,
            min_quorum_peers: 2,
            epoch_interval: Duration::from_millis(700),
            rules: None,
        })
        .expect("run node");
        return;
    }

    let base = env::temp_dir().join(format!("xcr_phone_mining_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let node1 = spawn_peer(&base.join("node1"), None);
    let node2 = spawn_peer(&base.join("node2"), Some(node1.addr));

    // Wait for the two nodes to seal their first epochs together.
    let deadline = Instant::now() + Duration::from_secs(20);
    while epoch_of(node1.addr).is_none_or(|e| e.0 < 2) {
        assert!(Instant::now() < deadline, "nodes didn't start sealing");
        thread::sleep(Duration::from_millis(50));
    }

    // The phone: a wallet key with no node of its own. Rewards must land in this Pocket.
    let phone = xcr_sdk::pocket_keypair(&[0x6d; 32]);
    let phone_pk = phone.public_key();
    let phone_addr = phone.address();
    assert_eq!(pocket_balance(node1.addr, phone_addr), Amount::ZERO);

    // A job is open, and work below the difficulty or for an ended epoch is refused.
    let job = fetch_mining_job(node2.addr).expect("mining job");
    assert!(job.open, "node should be taking shares");
    let stale = submit_earn_only_share(node2.addr, phone_pk, EpochId(0), 1, 0).unwrap();
    assert!(!stale.accepted);
    assert!(stale.message.contains("epoch has ended"), "{stale:?}");
    let fresh = fetch_mining_job(node2.addr).unwrap();
    // Find a nonce that does NOT meet the difficulty, to show it's refused.
    let mut pad = Vec::new();
    let weak = (0u64..)
        .find(|&n| {
            xcr_ponc::ComputeShare::try_earn_only_share_at_nonce(
                fresh.epoch,
                &fresh.epoch_seed,
                phone_addr,
                n,
                0,
                fresh.min_cpu_zero_bits,
                &fresh.vm,
                &mut pad,
            )
            .is_none()
        })
        .unwrap();
    let refused = submit_earn_only_share(node2.addr, phone_pk, fresh.epoch, weak, 0).unwrap();
    assert!(!refused.accepted, "{refused:?}");

    // Mine through node 2 until the phone's own Pocket has been paid.
    let epoch_before = epoch_of(node1.addr).unwrap();
    let miner = EarnOnlyMiner::start(node2.addr, phone_pk, MinerSettings::FULL, false);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if pocket_balance(node1.addr, phone_addr) > Amount::ZERO {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "phone wasn't paid within 60 s: {:?}",
            miner.report()
        );
        thread::sleep(Duration::from_millis(100));
    }
    let report = miner.report();
    assert!(report.shares_accepted >= 1, "{report:?}");
    assert!(report.hashes > 0);

    // Epochs kept sealing while the phone mined: it never took a coordinator's or a voter's
    // place. Both nodes agree on the phone's balance.
    let deadline = Instant::now() + Duration::from_secs(10);
    while epoch_of(node1.addr).is_none_or(|e| e.0 < epoch_before.0 + 3) {
        assert!(Instant::now() < deadline, "epochs stopped sealing");
        thread::sleep(Duration::from_millis(50));
    }
    miner.stop();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (b1, b2) = (
            pocket_balance(node1.addr, phone_addr),
            pocket_balance(node2.addr, phone_addr),
        );
        if b1 == b2 && b1 > Amount::ZERO {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "nodes disagree: {b1:?} vs {b2:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }

    drop(node2);
    drop(node1);
    let _ = fs::remove_dir_all(&base);
}
