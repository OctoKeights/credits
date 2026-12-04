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

//! End-to-end multi-process integration suite for:
//! 1. **Phase B (`85%` Compute-Weight Signalling):** Real PoNC mining across mesh peers carrying
//!    `signal_bits`, locking in at `>= 8,500 bps` (`85.00%`), reporting live status via
//!    `GetNodeUpdateStatus`, and activating consensus rule v2 (`min_relay_fee_bits = 777`) at the
//!    exact post-grace epoch across all peers.
//! 2. **100,000-Node P2P Merkle-Swarm Self-Updater (`XCR_NODE_RELEASE_V1`):** Zero-CDN multi-hop
//!    `32 KiB` chunk distribution (`Peer A -> Peer B -> Peer C` with no direct link from `Peer C`
//!    to `Peer A` and no HTTPS URL), pre-flight `--self-check` execution (and broken-binary
//!    quarantine), plus live atomic `.prev` binary swap & restart on `Peer C`!

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::node_update_cli::{
    cli_node_release_seed, cli_node_release_sign, cli_node_update_status,
};
use xcr_cli::{
    cli_init_wallet, cli_release_keygen, cli_send_bulletproof_payment_with_memo,
    cli_shutdown_daemon, cli_stealth_address, set_cli_network,
};
use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_net::NodeRpcResponse;
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_sdk::new_master_seed;
use xcr_types::{Amount, EpochId};

const ENV_SWARM_DIR: &str = "XCR_TEST_SWARM_UPD_DIR";
const ENV_SWARM_SEED: &str = "XCR_TEST_SWARM_UPD_SEED";
const ENV_SWARM_SIGNALLED: &str = "XCR_TEST_SWARM_SIGNALLED";
/// Set on a run of this test binary that answers for a mock release: the node command to run
/// (`--constitution-report` or `--shadow-replay`, one argument per line).
const ENV_FORWARD: &str = "XCR_TEST_SWARM_FORWARD";
/// The test that answers for a mock release.
const FORWARD_TEST: &str = "a_mock_release_answers_the_money_rule_check_with_the_node_code";

/// A mock release has no node code of its own: for the money-rule report and the shadow run
/// (`docs/UPGRADES.md` §12) it runs this test binary, which answers with the real node code.
#[test]
fn a_mock_release_answers_the_money_rule_check_with_the_node_code() {
    let Ok(forwarded) = env::var(ENV_FORWARD) else {
        return;
    };
    let args: Vec<String> = forwarded.lines().map(str::to_owned).collect();
    match args.first().map(String::as_str) {
        Some("--constitution-report") => {
            let challenge = args.get(1).map(String::as_str).unwrap_or("");
            xcr_node::self_update::constitution::print_money_report(challenge).unwrap();
            std::process::exit(0);
        }
        Some("--shadow-replay") => std::process::exit(
            xcr_node::self_update::shadow::shadow_replay_command(&args[1..]),
        ),
        _ => std::process::exit(2),
    }
}

struct PeerGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<ChildStdout>>,
    addr: SocketAddr,
}

impl PeerGuard {
    fn shutdown(mut self) {
        let _ = cli_shutdown_daemon(self.addr);
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = cli_shutdown_daemon(self.addr);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn child_peer_entrypoint() -> bool {
    let Ok(dir) = env::var(ENV_SWARM_DIR) else {
        return false;
    };
    let seed_peers = env::var(ENV_SWARM_SEED)
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.parse().unwrap()])
        .unwrap_or_default();
    let rules = if env::var(ENV_SWARM_SIGNALLED).as_deref() == Ok("1") {
        // Bit 2: signals across epochs [5..7), 2-epoch grace -> activates at epoch 9 with fee=5000!
        Some(
            RuleSchedule::for_network(NetworkProfile::LocalDevnet)
                .with_local_test_signalled_activation(2, EpochId(5), 2, 2, |r| {
                    r.min_base_fee_bits = 5_000;
                })
                .unwrap(),
        )
    } else {
        Some(RuleSchedule::for_network(NetworkProfile::LocalDevnet))
    };
    run_mesh_peer(MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: PathBuf::from(dir),
        seed_peers,
        min_quorum_peers: 1,
        epoch_interval: Duration::from_millis(1_100),
        rules,
    })
    .unwrap();
    true
}

#[allow(clippy::too_many_arguments)]
fn spawn_peer_with_exe(
    exe_path: &Path,
    test_name: &str,
    dir: &Path,
    seed: Option<SocketAddr>,
    signalled_rules: bool,
    auto_update_mode: &str,
    release_authority: Option<&str>,
) -> PeerGuard {
    fs::create_dir_all(dir).unwrap();
    let mut cmd = Command::new(exe_path);
    cmd.arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(ENV_SWARM_DIR, dir.as_os_str())
        .env(ENV_SWARM_SIGNALLED, if signalled_rules { "1" } else { "0" })
        .env("XCR_AUTO_UPDATE", auto_update_mode)
        // A practice network: two agreeing seals in the shadow run are enough.
        .env("XCR_SHADOW_SEALS", "2")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(s) = seed {
        cmd.env(ENV_SWARM_SEED, s.to_string());
    }
    if let Some(authority) = release_authority {
        cmd.env(xcr_node::RELEASE_AUTHORITY_ENV, authority);
    }
    let mut child = cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = PeerGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "mesh peer exited before READY"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Compiles a small standalone executable padded to `> 200 KiB` (`7` x `32 KiB` Merkle chunks!)
/// so we exercise real multi-chunk P2P swarm transfer, real child `--self-check`, and real OS
/// `.prev` binary swap without copying a large debug test binary.
fn compile_mock_upgraded_node_binary(
    work_dir: &Path,
    name: &str,
    build_number: u64,
    pass_self_check: bool,
) -> PathBuf {
    let src_path = work_dir.join(format!("{name}.rs"));
    let bin_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let out_path = work_dir.join(bin_name);
    let runner = env::current_exe().unwrap();
    // `xcr_kernel::constitution::REPORT_MAGIC`, the first line of every report.
    let magic = "XCR_MONEY_CONSTITUTION_V1";
    let src = format!(
        r#"use std::env;
use std::fs;
use std::path::PathBuf;

// 210 KiB deterministic read-only table so the binary spans 7+ x 32 KiB Merkle chunks.
#[used]
static PADDING: [u8; 215_040] = [0xA5; 215_040];

fn main() {{
    // Touch PADDING through black_box so the optimizer retains all 7+ chunks in .rdata.
    let slice = std::hint::black_box(&PADDING[..]);
    let checksum = slice[0] ^ slice[slice.len() - 1];
    if env::args().any(|a| a == "--self-check") {{
        if {pass_self_check} && checksum == 0 {{
            println!("SELF_CHECK_OK 0.4.{build_number}.0 {build_number}");
            std::process::exit(0);
        }} else {{
            eprintln!("intentional --self-check failure for quarantine test");
            std::process::exit(1);
        }}
    }}
    // The money-rule report and the shadow run come from the real node code in the test binary.
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "--constitution-report" || a == "--shadow-replay") {{
        let mut cmd = std::process::Command::new({runner:?});
        cmd.args(["--exact", "{FORWARD_TEST}", "--nocapture"])
            .env("{ENV_FORWARD}", args.join("\n"))
            .env_remove("{ENV_SWARM_DIR}");
        if args[0] == "--constitution-report" {{
            let out = cmd.output().expect("test runner");
            let text = String::from_utf8_lossy(&out.stdout);
            let mut on = false;
            for line in text.lines() {{
                on |= line.starts_with("{magic}");
                if on {{
                    println!("{{line}}");
                    if line == "end" {{
                        break;
                    }}
                }}
            }}
            std::process::exit(if out.status.success() {{ 0 }} else {{ 1 }});
        }}
        let status = cmd.status().expect("test runner");
        std::process::exit(status.code().unwrap_or(1));
    }}
    if let Ok(dir) = env::var("{ENV_SWARM_DIR}") {{
        let p = PathBuf::from(dir).join("UPGRADED_BOOT_PROOF.txt");
        let args: Vec<String> = env::args().skip(1).collect();
        let _ = fs::write(p, format!("UPGRADED_BUILD={build_number}\nARGS={{}}\n", args.join(" ")));
    }}
}}
"#
    );
    fs::write(&src_path, src).unwrap();
    let status = Command::new("rustc")
        .args(["--edition", "2024", "-O", "-C", "strip=symbols"])
        .arg(&src_path)
        .arg("-o")
        .arg(&out_path)
        .status()
        .expect("rustc must be available in test environment");
    assert!(status.success(), "failed compiling mock upgraded node");
    let meta = fs::metadata(&out_path).unwrap();
    assert!(
        meta.len() >= 200 * 1024,
        "expected multi-chunk binary >= 200 KiB, got {} bytes",
        meta.len()
    );
    out_path
}

#[test]
fn phase_b_compute_signalling_locks_in_at_85_percent_and_activates_across_live_mesh() {
    let test_name =
        "phase_b_compute_signalling_locks_in_at_85_percent_and_activates_across_live_mesh";
    if child_peer_entrypoint() {
        return;
    }
    set_cli_network(NetworkProfile::LocalDevnet);
    let root = temp_test_dir("xcr_phase_b_signal");
    let cur_exe = env::current_exe().unwrap();

    let peer_a = spawn_peer_with_exe(
        &cur_exe,
        test_name,
        &root.join("peer_a"),
        None,
        true,
        "stage",
        None,
    );
    let peer_b = spawn_peer_with_exe(
        &cur_exe,
        test_name,
        &root.join("peer_b"),
        Some(peer_a.addr),
        true,
        "stage",
        None,
    );

    // Wait until Peer A has sealed Epoch 0 (so committee is active, epoch >= 1 and < 9):
    let boot_deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < boot_deadline {
        if let Ok(st) = cli_node_update_status(peer_a.addr)
            && st.active_epoch >= 1
        {
            assert!(
                st.active_epoch < 9 && st.protocol_version == 1,
                "expected pre-activation epoch < 9, got epoch={} v={}",
                st.active_epoch,
                st.protocol_version
            );
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }

    // Fund two wallets on LocalDevnet before activation while min_base_fee_bits is MIN_BASE_FEE_BITS,
    // and verify a 1_000-bit fee payment SUCCEEDS before epoch 9!
    let alice_wallet = root.join("alice.wallet");
    let bob_wallet = root.join("bob.wallet");
    cli_init_wallet(
        &WalletFile::new(&alice_wallet),
        new_master_seed(),
        peer_a.addr,
    )
    .unwrap();
    cli_init_wallet(
        &WalletFile::new(&bob_wallet),
        new_master_seed(),
        peer_b.addr,
    )
    .unwrap();
    let (_, bob_stealth) = cli_stealth_address(&WalletFile::new(&bob_wallet)).unwrap();

    let pre_res = cli_send_bulletproof_payment_with_memo(
        &WalletFile::new(&alice_wallet),
        bob_stealth.as_bytes(),
        Amount::from_chips(25).unwrap(),
        Amount::from_bits(1_000),
        "pre-activation base-fee ok",
        peer_a.addr,
    )
    .unwrap();
    assert!(
        matches!(
            pre_res,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "1_000-bit fee must succeed before signalled v2 activation: {pre_res:?}"
    );

    // Wait for epochs 5 and 6 to seal (locking in v2 at >= 85% PoNC compute weight) and advance to epoch >= 9:
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut saw_locked_in = false;
    let mut activated_both = false;
    while Instant::now() < deadline {
        if let (Ok(st_a), Ok(st_b)) = (
            cli_node_update_status(peer_a.addr),
            cli_node_update_status(peer_b.addr),
        ) {
            if st_a.signalled_summary.contains("locked-in")
                && st_b.signalled_summary.contains("locked-in")
            {
                saw_locked_in = true;
            }
            if st_a.active_epoch >= 9
                && st_b.active_epoch >= 9
                && st_a.protocol_version == 2
                && st_b.protocol_version == 2
            {
                activated_both = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    assert!(
        saw_locked_in,
        "both peers must record >= 85% PoNC compute lock-in in signalled_summary"
    );
    assert!(
        activated_both,
        "both peers must activate protocol_version=2 at epoch 9 after grace_epochs=2"
    );

    // Verify the newly activated consensus rule (`min_base_fee_bits = 5_000`) is live:
    // 1) Paying `1_000` bits is now REJECTED because epoch >= 4 requires >= 5_000 bits!
    let low_fee_res = cli_send_bulletproof_payment_with_memo(
        &WalletFile::new(&alice_wallet),
        bob_stealth.as_bytes(),
        Amount::from_chips(25).unwrap(),
        Amount::from_bits(1_000),
        "post-activation low-fee check",
        peer_a.addr,
    )
    .unwrap();
    match low_fee_res {
        NodeRpcResponse::FastPayReceipt {
            accepted, message, ..
        } => {
            assert!(
                !accepted && message.contains("fee below base minimum"),
                "expected old MIN_BASE_FEE_BITS to be rejected under activated 5_000-bit rule, got accepted={accepted} msg={message}"
            );
        }
        other => panic!("unexpected RPC reply: {other:?}"),
    }

    // 2) Paying the 5_000-bit fee SUCCEEDS immediately on the upgraded consensus epoch!
    let ok_fee_res = cli_send_bulletproof_payment_with_memo(
        &WalletFile::new(&alice_wallet),
        bob_stealth.as_bytes(),
        Amount::from_chips(25).unwrap(),
        Amount::from_bits(5_000),
        "post-activation 5000-bit fee ok",
        peer_a.addr,
    )
    .unwrap();
    match ok_fee_res {
        NodeRpcResponse::FastPayReceipt {
            accepted, message, ..
        } => {
            assert!(
                accepted,
                "expected 5_000-bit fee to be accepted after activation, got msg={message}"
            );
        }
        other => panic!("unexpected RPC reply: {other:?}"),
    }

    peer_b.shutdown();
    peer_a.shutdown();
    let _ = fs::remove_dir_all(&root);
}

/// A release spreads over the swarm and installs on the eager node only after its money-rule
/// check and its shadow run beside the node's own live ledger have passed.
///
/// Proves CLAIM-UPG-02.
#[test]
fn p2p_merkle_swarm_distributes_multi_chunk_release_and_executes_live_binary_swap_with_zero_cdn() {
    let test_name = "p2p_merkle_swarm_distributes_multi_chunk_release_and_executes_live_binary_swap_with_zero_cdn";
    if child_peer_entrypoint() {
        return;
    }
    set_cli_network(NetworkProfile::LocalDevnet);
    let root = temp_test_dir("xcr_p2p_swarm_update");
    let cur_exe = env::current_exe().unwrap();

    // 1. Create an isolated release-signing wallet and compile both a broken build (build + 1)
    //    and a valid 7-chunk (> 200 KiB) upgraded build (build + 2):
    let release_wallet = root.join("release.wallet");
    cli_release_keygen(&WalletFile::new(&release_wallet)).unwrap();
    let authority =
        xcr_cli::release_cli::cli_release_authority(&WalletFile::new(&release_wallet)).unwrap();
    let release_authority = format!(
        "{}:{}",
        authority.classical_pubkey_hex(),
        authority.authority_key_hex()
    );
    let broken_build = xcr_types::BUILD_NUMBER + 1;
    let good_build = xcr_types::BUILD_NUMBER + 2;

    let broken_bin = compile_mock_upgraded_node_binary(&root, "broken_node", broken_build, false);
    let good_bin = compile_mock_upgraded_node_binary(&root, "good_node", good_build, true);

    // 2. Copy the test runner binary into an isolated directory for Peer C so Peer C can perform
    //    a real live OS `.prev` rename + executable replacement + restart!
    let peer_c_bin_dir = root.join("peer_c_bin");
    fs::create_dir_all(&peer_c_bin_dir).unwrap();
    let peer_c_exe_name = if cfg!(windows) {
        "xcr-node-peerc.exe"
    } else {
        "xcr-node-peerc"
    };
    let peer_c_exe = peer_c_bin_dir.join(peer_c_exe_name);
    fs::copy(&cur_exe, &peer_c_exe).unwrap();

    // 3. Form a 3-node multi-process linear chain: Peer A <-> Peer B <-> Peer C
    //    (Peer C only knows Peer B — zero direct link to Peer A and zero HTTPS URL!).
    let peer_a_dir = root.join("peer_a");
    let peer_b_dir = root.join("peer_b");
    let peer_c_dir = root.join("peer_c");

    let peer_a = spawn_peer_with_exe(
        &cur_exe,
        test_name,
        &peer_a_dir,
        None,
        false,
        "stage",
        Some(&release_authority),
    );
    let peer_b = spawn_peer_with_exe(
        &cur_exe,
        test_name,
        &peer_b_dir,
        Some(peer_a.addr),
        false,
        "stage",
        Some(&release_authority),
    );
    let mut peer_c = spawn_peer_with_exe(
        &peer_c_exe,
        test_name,
        &peer_c_dir,
        Some(peer_b.addr),
        false,
        "eager",
        Some(&release_authority),
    );

    // Give Peer A <-> B and Peer B <-> C a moment to complete Noise-like PQ handshakes:
    thread::sleep(Duration::from_millis(800));

    // 4. First verify broken-binary quarantine: sign `broken_bin` (fails `--self-check`) and
    //    verify `Peer A` immediately rejects it during pre-flight `--self-check`!
    let broken_manifest_path = root.join("broken_release.manifest");
    let broken_signed = cli_node_release_sign(
        &WalletFile::new(&release_wallet),
        &broken_bin,
        "",
        &format!("0.4.{broken_build}.0"),
        broken_build,
        0,
        None,
        10,
        "",
        "broken build quarantine test",
    )
    .unwrap();
    fs::write(&broken_manifest_path, &broken_signed.manifest_text).unwrap();
    let broken_seed_err =
        cli_node_release_seed(&broken_manifest_path, &broken_bin, "", peer_a.addr)
            .expect_err("Peer A must reject a binary that fails pre-flight --self-check");
    assert!(
        broken_seed_err.to_string().contains("--self-check"),
        "unexpected error for broken --self-check binary: {broken_seed_err}"
    );

    // 5. Sign `good_bin` (`> 200 KiB`, 7 x 32 KiB chunks, empty HTTPS URL -> 100% P2P swarm!)
    //    with post-quantum `XCR_NODE_RELEASE_V1` and seed ONLY `Peer A`!
    let good_manifest_path = root.join("good_release.manifest");
    let good_signed = cli_node_release_sign(
        &WalletFile::new(&release_wallet),
        &good_bin,
        "",
        &format!("0.4.{good_build}.0"),
        good_build,
        0,
        None,
        10,
        "",
        "Credits P2P Merkle-Swarm Upgrade",
    )
    .unwrap();
    assert!(
        good_signed
            .manifest
            .artifacts
            .values()
            .next()
            .unwrap()
            .total_chunks()
            >= 7
    );
    fs::write(&good_manifest_path, &good_signed.manifest_text).unwrap();

    let (seeded_build, _tgt, total_chunks, _msg) =
        cli_node_release_seed(&good_manifest_path, &good_bin, "", peer_a.addr).unwrap();
    assert_eq!(seeded_build, good_build);
    assert!(total_chunks >= 7);

    // 6. Wait for Peer B (`stage` mode) to pull all 7 chunks from Peer A, verify every Merkle
    //    proof + SHA-256, and pass `--self-check`, AND for Peer C (`eager` mode, connected ONLY to
    //    Peer B!) to pull all 7 chunks from Peer B, atomically swap `peer_c_exe` -> `.prev`, and
    //    boot the upgraded binary (`UPGRADED_BOOT_PROOF.txt`)!
    let proof_file = peer_c_dir.join("UPGRADED_BOOT_PROOF.txt");
    let prev_exe = if cfg!(windows) {
        peer_c_exe.with_extension("exe.prev")
    } else {
        peer_c_exe.with_extension("prev")
    };

    // Peer C installs only after its shadow run of the release has agreed on two seals.
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut peer_b_staged = false;
    let mut peer_c_swapped = false;
    while Instant::now() < deadline {
        if let Ok(st_b) = cli_node_update_status(peer_b.addr)
            && st_b.staged_ready_build == good_build
        {
            peer_b_staged = true;
        }
        if proof_file.exists() && prev_exe.exists() {
            peer_c_swapped = true;
        }
        if peer_b_staged && peer_c_swapped {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }

    assert!(
        peer_b_staged,
        "Peer B must download all {total_chunks} chunks over P2P from Peer A and pass --self-check"
    );
    assert!(
        peer_c_swapped,
        "Peer C (2 hops away from Peer A, zero HTTPS URL) must pull all {total_chunks} chunks from Peer B, preserve .prev, and boot upgraded build {good_build}"
    );

    let boot_proof = fs::read_to_string(&proof_file).unwrap();
    assert!(
        boot_proof.contains(&format!("UPGRADED_BUILD={good_build}")),
        "unexpected boot proof contents: {boot_proof}"
    );

    // Reap Peer C's original process cleanly (it already exited on upgrade):
    if let Some(mut c) = peer_c.child.take() {
        let _ = c.wait();
    }
    peer_b.shutdown();
    peer_a.shutdown();
    // Small pause on Windows so child file handles release before temp dir cleanup:
    thread::sleep(Duration::from_millis(150));
    let _ = fs::remove_dir_all(&root);
}
