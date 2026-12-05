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

use std::env;
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX, NetworkProfile,
    VerifiableGenesisBeacon,
};
use xcr_node::{
    AutoUpdateMode, MeshPeerConfig, check_startup_boot_watchdog, current_ponc_miner_threads,
    execute_local_self_check, is_gpu_zk_boost_enabled, run_mesh_peer, run_node_daemon,
    set_gpu_zk_boost_enabled, set_node_auto_update_mode, set_ponc_miner_threads,
};
use xcr_storage::PersistentLedger;

fn resolve_peer_endpoint(spec: &str) -> Result<Vec<SocketAddr>, String> {
    spec.to_socket_addrs()
        .map(|iter| iter.collect())
        .map_err(|e| format!("unable to resolve peer '{spec}': {e}"))
}

/// What `xcr-node` prints when it is run with no command, `help`, or a command it doesn't know.
const USAGE: &str = "\
Usage: xcr-node <command> [flags]

Commands:
  peer            Join a network as a full node (--testnet, --mainnet or --network <name>)
  daemon          Run a single-node development network
  genesis-status  Show how far the mainnet launch countdown has run
  compact-wal     Rewrite a node's log as one checkpoint (--data-dir <dir>)
  repair-wal      Cut a log damaged in the middle at the damage, keeping a copy (--data-dir <dir>)
  self-check      Check that this binary can start on this machine
  release-suite   Recompute every pinned message, log record, fee split and refusal
  constitution-report <hex>
                  (internal) Print this updated version's money rules for a running node to check
  shadow-replay <wal> --network <name> --from-epoch <n>
                  (internal) Replay a running node's log read-only, as a release's shadow run
  version         Print the version
  gpu-worker      (internal) The process a node starts to run OpenCL outside itself

The end-to-end demonstration that this binary used to run when given no command is now
`cargo run --release -p xcr-node --example genesis_simulation`.";

/// Starts this binary again as `xcr-node gpu-worker`, the process that loads OpenCL, so that no
/// vendor GPU driver runs inside the node (`xcr_gpu_sys::worker`). Only Linux has an OpenCL path.
#[cfg(target_os = "linux")]
fn start_opencl_gpu_worker() -> Option<String> {
    // `/proc/self/exe` is the running binary even after a self-update has replaced the file.
    xcr_node::start_gpu_worker(
        std::path::Path::new("/proc/self/exe"),
        &[xcr_gpu_sys::worker::WORKER_COMMAND],
    )
}

#[cfg(not(target_os = "linux"))]
fn start_opencl_gpu_worker() -> Option<String> {
    None
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    // The GPU worker: no data folder, no keys, no network; it answers the node on its pipes.
    if args.first().map(String::as_str) == Some(xcr_gpu_sys::worker::WORKER_COMMAND) {
        process::exit(xcr_gpu_sys::worker::run_worker_on_stdio());
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("xcr-node {}", xcr_types::FULL_VERSION);
        return;
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--release-suite" | "release-suite")
    ) {
        match xcr_node::self_update::run_release_suite() {
            Ok(report) => {
                print!("{report}");
                return;
            }
            Err(err) => {
                eprintln!("RELEASE_SUITE_FAILED: {err}");
                process::exit(1);
            }
        }
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--self-check" | "self-check")
    ) {
        match execute_local_self_check() {
            Ok(banner) => {
                println!("{banner}");
                return;
            }
            Err(err) => {
                eprintln!("SELF_CHECK_FAILED: {err}");
                process::exit(1);
            }
        }
    }
    // A running node asks a release it is about to install for its money rules, and later runs
    // it read-only beside itself on its own log (docs/UPGRADES.md §12).
    if matches!(
        args.first().map(String::as_str),
        Some("--constitution-report" | "constitution-report")
    ) {
        let challenge = args.get(1).map(String::as_str).unwrap_or("");
        if let Err(err) = xcr_node::self_update::constitution::print_money_report(challenge) {
            eprintln!("constitution-report: {err}");
            process::exit(2);
        }
        return;
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--shadow-replay" | "shadow-replay")
    ) {
        process::exit(xcr_node::self_update::shadow::shadow_replay_command(
            &args[1..],
        ));
    }
    if args.first().map(String::as_str) == Some("genesis-status") {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let status = VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None);
        println!("==========================================================================");
        println!("  Credits (∀ / XCR) — 1 January 2027 Fair-Launch Genesis Gate");
        println!("==========================================================================");
        println!("  Node Build         : {}", xcr_types::FULL_VERSION);
        println!(
            "  Mainnet Chain ID   : {}",
            NetworkProfile::Mainnet.chain_id()
        );
        println!("  Target Genesis UTC : {MAINNET_GENESIS_ISO8601} (Unix {MAINNET_GENESIS_UNIX})");
        println!("  Genesis Supply     : ∀ 0.000000 XCR (Zero Premine / Zero Insider Allocation)");
        match status {
            GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining, ..
            } => {
                let days = seconds_remaining / 86_400;
                let hours = (seconds_remaining % 86_400) / 3_600;
                let mins = (seconds_remaining % 3_600) / 60;
                println!("  Gate Status        : STANDBY ARMED (Early Pre-Mine Blocked)");
                println!("  Countdown to Epoch0: {days}d {hours}h {mins}m ({seconds_remaining}s)");
            }
            GenesisStandbyStatus::AwaitingPublicBeacon { .. } => {
                println!(
                    "  Gate Status        : GENESIS WINDOW OPEN — Awaiting Bitcoin Block Beacon"
                );
            }
            GenesisStandbyStatus::ReadyToLaunch(_) => {
                println!("  Gate Status        : LIVE");
            }
        }
        match xcr_consensus::MAINNET_BTC_GENESIS_CHECKPOINT {
            Some(checkpoint) => println!(
                "  Bitcoin Checkpoint : height {} ({})",
                checkpoint.height,
                checkpoint.block_hash().to_hex()
            ),
            None => println!(
                "  Bitcoin Checkpoint : NOT PINNED — this build cannot unlock Mainnet Epoch 0"
            ),
        }
        println!(
            "  Epoch 0 Seed From  : first Bitcoin block dated >= genesis, after {} confirmations",
            xcr_consensus::GENESIS_CROSSING_CONFIRMATIONS
        );
        println!("==========================================================================");
        return;
    }
    if args.first().map(String::as_str) == Some("peer") {
        let mut network = NetworkProfile::LocalDevnet;
        let mut bind_addr: SocketAddr = "127.0.0.1:9500".parse().unwrap();
        let mut data_dir = PathBuf::from("./peer-data");
        let mut seed_peers: Vec<SocketAddr> = Vec::new();
        let mut min_quorum_peers: usize = 3;
        let mut epoch_ms: u64 = 60_000;
        let mut auto_update_mode: Option<AutoUpdateMode> = None;

        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--testnet" => {
                    network = NetworkProfile::TestnetBeta;
                    i += 1;
                }
                "--mainnet" => {
                    network = NetworkProfile::Mainnet;
                    i += 1;
                }
                flag @ ("--genesis-beacon" | "--genesis-headline") => {
                    eprintln!(
                        "{flag} was removed: a Bitcoin block hash alone cannot unlock Mainnet. \
                         The node fetches and verifies the Bitcoin header chain from its pinned \
                         checkpoint by itself, or takes one from `xcr-cli unlock-genesis-headers`."
                    );
                    process::exit(2);
                }
                "--network" if i + 1 < args.len() => {
                    network = match args[i + 1].as_str() {
                        "testnet" => NetworkProfile::TestnetBeta,
                        "mainnet" => NetworkProfile::Mainnet,
                        "devnet" => NetworkProfile::LocalDevnet,
                        other => {
                            eprintln!(
                                "invalid --network '{other}' (expected testnet|mainnet|devnet)"
                            );
                            process::exit(2);
                        }
                    };
                    i += 2;
                }
                "--bind" if i + 1 < args.len() => {
                    bind_addr = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --bind address '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--data-dir" if i + 1 < args.len() => {
                    data_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                }
                "--seed" if i + 1 < args.len() => {
                    let resolved = resolve_peer_endpoint(&args[i + 1]).unwrap_or_else(|e| {
                        eprintln!("invalid --seed '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    seed_peers.extend(resolved);
                    i += 2;
                }
                "--min-quorum-peers" if i + 1 < args.len() => {
                    min_quorum_peers = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --min-quorum-peers integer '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--epoch-ms" if i + 1 < args.len() => {
                    epoch_ms = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --epoch-ms integer '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--threads" if i + 1 < args.len() => {
                    let t: usize = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --threads integer '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    set_ponc_miner_threads(t.max(1));
                    i += 2;
                }
                "--no-gpu" => {
                    set_gpu_zk_boost_enabled(false);
                    i += 1;
                }
                "--auto-update" if i + 1 < args.len() => {
                    auto_update_mode = Some(AutoUpdateMode::parse(&args[i + 1]).unwrap_or_else(
                        || {
                            eprintln!(
                                "invalid --auto-update '{}' (expected canary|eager|locked-in|stage|off)",
                                args[i + 1]
                            );
                            process::exit(2);
                        },
                    ));
                    i += 2;
                }
                arg if arg.starts_with("--auto-update=") => {
                    let val = arg.trim_start_matches("--auto-update=");
                    auto_update_mode = Some(AutoUpdateMode::parse(val).unwrap_or_else(|| {
                        eprintln!(
                            "invalid --auto-update '{val}' (expected canary|eager|locked-in|stage|off)"
                        );
                        process::exit(2);
                    }));
                    i += 1;
                }
                other => {
                    eprintln!("unknown peer flag: {other}");
                    process::exit(2);
                }
            }
        }

        // Support comma-separated `XCR_SEED_PEERS=host1:9501,host2:9501` for cloud & container setups:
        if let Ok(env_seeds) = env::var("XCR_SEED_PEERS") {
            for entry in env_seeds
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(addrs) = resolve_peer_endpoint(entry) {
                    seed_peers.extend(addrs);
                }
            }
        }
        // Always merge built-in fallback introducers on Testnet/Mainnet even when explicit
        // `--seed` or `XCR_SEED_PEERS` is passed, so retiring any single bootstrap IP never
        // strands restarted nodes in a dead hub-and-spoke topology:
        let builtin_seeds: &[&str] = match network {
            NetworkProfile::TestnetBeta => xcr_consensus::TESTNET_SEED_NODES,
            NetworkProfile::Mainnet => xcr_consensus::MAINNET_SEED_NODES,
            NetworkProfile::LocalDevnet => &[],
        };
        for &seed in builtin_seeds {
            if let Ok(addrs) = resolve_peer_endpoint(seed) {
                for a in addrs {
                    if a != bind_addr && !seed_peers.contains(&a) {
                        seed_peers.push(a);
                    }
                }
            }
        }

        if let Ok(env_threads) = env::var("XCR_MINER_THREADS")
            && let Ok(parsed_t) = env_threads.trim().parse::<usize>()
        {
            set_ponc_miner_threads(parsed_t.max(1));
        }
        eprintln!(
            "[PoNC] Active CPU compute threads: {} (proportional difficulty-weighted Share-DAG)",
            current_ponc_miner_threads()
        );
        if is_gpu_zk_boost_enabled()
            && let Some(gpu_name) = start_opencl_gpu_worker()
        {
            eprintln!(
                "[PoNC-GPU] Headless GPU ZK prover ready in its worker process: {gpu_name} (0W idle until tx flow)"
            );
        }
        // `--mainnet` boots directly into the Live Standby Mesh before 2027-01-01T00:00:00Z,
        // holding encrypted peer sessions open and unlocking Epoch 0 automatically at midnight UTC:
        if network == NetworkProfile::Mainnet {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if let GenesisStandbyStatus::StandbyCountdown {
                seconds_remaining, ..
            } = VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None)
            {
                let days = seconds_remaining / 86_400;
                let hours = (seconds_remaining % 86_400) / 3_600;
                let mins = (seconds_remaining % 3_600) / 60;
                println!(
                    "[STANDBY] Mainnet ({}) armed in Live Standby Mesh — {days}d {hours}h {mins}m until {} (auto-unlocks once the first Bitcoin block of 2027 has {} confirmations, about an hour later).",
                    network.chain_id(),
                    MAINNET_GENESIS_ISO8601,
                    xcr_consensus::GENESIS_CROSSING_CONFIRMATIONS
                );
            }
            if xcr_consensus::MAINNET_BTC_GENESIS_CHECKPOINT.is_none() {
                eprintln!(
                    "[STANDBY] WARNING: this build has no pinned Bitcoin genesis checkpoint and can never unlock Mainnet Epoch 0. Install the final Mainnet readiness release before {MAINNET_GENESIS_ISO8601}."
                );
            }
        }

        // Default `xcr-node peer` to automatic `1% -> 10% -> 100%` Canary P2P swarm self-updates
        // unless overridden by `--auto-update` or `XCR_AUTO_UPDATE`:
        let chosen_mode = auto_update_mode.unwrap_or_else(|| {
            let from_env = env::var(xcr_node::self_update::AUTO_UPDATE_ENV).ok();
            match xcr_node::self_update::auto_update_mode_from_env_value(from_env.as_deref()) {
                Ok(mode) => mode.unwrap_or(AutoUpdateMode::Canary),
                Err(why) => {
                    eprintln!("{why}");
                    process::exit(2);
                }
            }
        });
        set_node_auto_update_mode(chosen_mode);

        // Boot-health watchdog: if a newly applied binary crashed twice before reaching `READY`,
        // automatically restore `<exe>.prev` and re-exec immediately!
        let _ = fs::create_dir_all(&data_dir);
        if let Ok(true) = check_startup_boot_watchdog(&data_dir)
            && let Ok(restored_exe) = env::current_exe()
            && let Err(err) = xcr_node::self_update::exec_or_spawn_updated_node(&restored_exe)
        {
            eprintln!("failed re-launching rolled-back node binary: {err}");
            process::exit(1);
        } else if data_dir.join("update_boot_guard.txt").exists() {
            // Normal attempt 1 or 2 under watchdog; cleared once `READY` is reached.
        }

        if let Err(err) = run_mesh_peer(MeshPeerConfig {
            network,
            bind_addr,
            data_dir,
            seed_peers,
            min_quorum_peers,
            epoch_interval: Duration::from_millis(epoch_ms.max(100)),
            rules: None,
        }) {
            eprintln!("xcr-node peer exited with error: {err}");
            process::exit(1);
        }
        return;
    }

    if args.first().map(String::as_str) == Some("compact-wal") {
        let mut data_dir = PathBuf::from("./peer-data");
        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--data-dir" if i + 1 < args.len() => {
                    data_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                }
                other => {
                    eprintln!("unknown compact-wal flag: {other}");
                    process::exit(2);
                }
            }
        }
        let wal_path = data_dir.join("credit.wal");
        let before_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let mut ledger = PersistentLedger::open(&wal_path).unwrap_or_else(|e| {
            eprintln!("failed to open {}: {e}", wal_path.display());
            process::exit(1);
        });
        let before_root = ledger.state_merkle_root();
        let epochs = ledger.latest_epoch.0;
        let pockets = ledger.pockets.len();
        let txs = ledger.finalized_txs.len();
        if let Err(e) = ledger.compact_checkpoint() {
            eprintln!("compact_checkpoint failed: {e}");
            process::exit(1);
        }
        drop(ledger);
        let after_bytes = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        let verified = PersistentLedger::open(&wal_path).unwrap_or_else(|e| {
            eprintln!("failed to reopen compacted {}: {e}", wal_path.display());
            process::exit(1);
        });
        let after_root = verified.state_merkle_root();
        if before_root != after_root {
            eprintln!("CRITICAL: state_merkle_root mismatch ({before_root} != {after_root})");
            process::exit(1);
        }
        println!("WAL Path          : {}", wal_path.display());
        println!("Settled Epoch     : {epochs}");
        println!("Pockets / Txs     : {pockets} pockets | {txs} finalized txs");
        println!("Compacted Bytes   : {before_bytes} B -> {after_bytes} B");
        println!("Verified Root     : {after_root} (100% lossless match)");
        return;
    }

    // A log damaged in the middle stops the node rather than silently losing the records after
    // the damage. This is the operator's way past it once they choose to lose those records:
    // the node catches up on them from its peers. Run it with the node stopped.
    if args.first().map(String::as_str) == Some("repair-wal") {
        let mut data_dir = PathBuf::from("./peer-data");
        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--data-dir" if i + 1 < args.len() => {
                    data_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                }
                other => {
                    eprintln!("unknown repair-wal flag: {other}");
                    process::exit(2);
                }
            }
        }
        let wal_path = data_dir.join("credit.wal");
        match xcr_storage::cut_wal_at_damage(&wal_path) {
            Ok(None) => {
                println!(
                    "{} has no damage in the middle; nothing was changed",
                    wal_path.display()
                );
            }
            Ok(Some(cut)) => {
                println!("WAL Path          : {}", wal_path.display());
                println!(
                    "Damage            : byte offset {} (seq {}); next intact record at byte \
                     offset {} (seq {})",
                    cut.damage.offset,
                    cut.damage.expected_seq,
                    cut.damage.intact_offset,
                    cut.damage.intact_seq
                );
                println!("Copy Kept         : {}", cut.damaged_copy.display());
                println!("Bytes Cut         : {}", cut.bytes_cut);
                println!("Start the node again; it catches up on the rest from its peers.");
            }
            Err(e) => {
                eprintln!("failed to repair {}: {e}", wal_path.display());
                process::exit(1);
            }
        }
        return;
    }

    if args.first().map(String::as_str) == Some("daemon") {
        let mut bind_addr: SocketAddr = "127.0.0.1:9400".parse().unwrap();
        let mut data_dir = PathBuf::from("./credit-data");

        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--bind" if i + 1 < args.len() => {
                    bind_addr = args[i + 1].parse().unwrap_or_else(|e| {
                        eprintln!("invalid --bind address '{}': {e}", args[i + 1]);
                        process::exit(2);
                    });
                    i += 2;
                }
                "--data-dir" if i + 1 < args.len() => {
                    data_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                }
                other => {
                    eprintln!("unknown daemon flag: {other}");
                    process::exit(2);
                }
            }
        }

        if let Err(err) = run_node_daemon(bind_addr, &data_dir) {
            eprintln!("xcr-node daemon exited with error: {err}");
            process::exit(1);
        }
        return;
    }

    match args.first().map(String::as_str) {
        None | Some("help" | "--help" | "-h") => println!("{USAGE}"),
        Some(other) => {
            eprintln!("unknown command: {other}\n\n{USAGE}");
            process::exit(2);
        }
    }
}
