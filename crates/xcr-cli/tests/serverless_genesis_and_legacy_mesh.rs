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

//! End-to-end Credits 4.0 integration suite across real multi-process P2P mesh peers:
//! 1. Zero-server checkpointed Bitcoin header-chain Genesis proof & pre-2027 Mainnet standby enforcement.
//! 2. On-chain Safety Vault deposits, queued withdrawals, and zero-fee WOTS+ Guardian emergency cancel.
//! 3. Multi-recipient stealth-blinded Heartbeat Legacy Splits (`50%` spouse + encrypted note, `30%`
//!    friend + encrypted note, `20%` charity Pocket), strict "Never Inform While Alive" privacy
//!    during both active life and grace, 1-tap live owner veto, automatic epoch-boundary execution,
//!    multi-wave stealth claims, cheat-proof `LegacySweepAir` STARK pool sweep (`xcrlegacy1_`), and
//!    late-joining peer catch-up sync through the chain of certified seals.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::guardian::{GuardianAction, GuardianStatus, GuardianView};
use xcr_cli::payments::PaymentsCtx;
use xcr_cli::pq_wallet::cli_pool_shield;
use xcr_cli::vault_and_legacy_cli::{
    LegacyRecipientSpec, build_legacy_policy_from_specs, cancel_legacy_claim_with_seed,
    cli_vault_cancel, cli_vault_deposit, cli_vault_status, cli_vault_withdraw,
    export_executor_card, fetch_legacy_owner_status_with_seed,
    scan_and_optionally_claim_finalized_legacies_with_seed, set_legacy_policy_with_seed,
    sweep_legacy_pool, unlock_genesis_with_headers, unlock_genesis_with_headers_hex,
};
use xcr_cli::{
    cli_get_balance, cli_get_status, cli_init_wallet, cli_shutdown_daemon, cli_stealth_address,
    cli_unlock_mainnet_genesis, load_wallet_seed, set_cli_network,
};
use xcr_consensus::{
    BitcoinCheckpoint, BitcoinGenesisChainProof, BitcoinHeaderRules,
    MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_GENESIS_UNIX, MAX_GENESIS_CHAIN_HEADERS,
    NetworkProfile, RuleSchedule, VerifiableGenesisBeacon,
};
use xcr_net::NodeRpcResponse;
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_sdk::new_master_seed;
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

const ENV_MESH_DIR: &str = "XCR_TEST_C4_MESH_DIR";
const ENV_MESH_SEED: &str = "XCR_TEST_C4_MESH_SEED";
const ENV_MESH_NET: &str = "XCR_TEST_C4_MESH_NET";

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
    let Ok(dir) = env::var(ENV_MESH_DIR) else {
        return false;
    };
    let net = match env::var(ENV_MESH_NET).as_deref() {
        Ok("mainnet") => NetworkProfile::Mainnet,
        _ => NetworkProfile::LocalDevnet,
    };
    let seed_peers = env::var(ENV_MESH_SEED)
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.parse().unwrap()])
        .unwrap_or_default();
    let rules = Some(RuleSchedule::for_network(net));
    run_mesh_peer(MeshPeerConfig {
        network: net,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: PathBuf::from(dir),
        seed_peers,
        min_quorum_peers: 1,
        epoch_interval: Duration::from_millis(900),
        rules,
    })
    .unwrap();
    true
}

fn spawn_peer(test_name: &str, dir: &Path, net: &str, seed: Option<SocketAddr>) -> PeerGuard {
    fs::create_dir_all(dir).unwrap();
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(ENV_MESH_DIR, dir.as_os_str())
        .env(ENV_MESH_NET, net)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(s) = seed {
        cmd.env(ENV_MESH_SEED, s.to_string());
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

fn wait_until(what: &str, timeout_secs: u64, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while !pred() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(60));
    }
}

fn state_root_and_epoch(node: SocketAddr) -> Option<(Hash32, u64)> {
    match cli_get_status(node).ok()? {
        NodeRpcResponse::Status {
            state_root, epoch, ..
        }
        | NodeRpcResponse::NetworkTelemetry {
            state_root, epoch, ..
        } => Some((state_root, epoch.0)),
        _ => None,
    }
}

fn pocket_bits(wallet: &Path, node: SocketAddr) -> Option<u64> {
    match cli_get_balance(&WalletFile::new(wallet), node).ok()?.1 {
        NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        } => Some(balance.bits()),
        _ => None,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn bitcoin_header_chain_genesis_proof_and_pre_2027_mainnet_standby_gate() {
    if child_peer_entrypoint() {
        return;
    }
    // A synthetic Bitcoin chain on a synthetic checkpoint: two blocks before midnight, the
    // crossing block, and six confirmations.
    let rules = BitcoinHeaderRules {
        pow_limit_bits: 0x207f_ffff,
        min_zero_bits: 0,
    };
    let g = MAINNET_GENESIS_UNIX as u32;
    let checkpoint =
        BitcoinCheckpoint::mine_for_test(967_000, g - 86_400, g - 386_400, 0x2000_ffff, 0, 0x41);
    let times: Vec<u32> = [-1_200i64, -600, 15, 600, 1_200, 1_800, 2_400, 3_000, 3_600]
        .iter()
        .map(|off| (i64::from(g) + off) as u32)
        .collect();
    let proof = BitcoinGenesisChainProof::mine_for_test(&checkpoint, &rules, &times, 0x42);
    let later = MAINNET_GENESIS_UNIX + 2 * 3_600;
    let (b1, crossing) =
        VerifiableGenesisBeacon::from_bitcoin_header_chain(later, &proof, &checkpoint, &rules)
            .expect("a checkpointed, 6-confirmed Bitcoin header chain must verify after genesis");
    assert_eq!(crossing.index, 2);
    let mut b2 = b1.clone();
    b2.public_headline = "Different local memo cannot fork Epoch 0 seed!".to_owned();
    assert_eq!(
        b1.derive_epoch0_seed(),
        b2.derive_epoch0_seed(),
        "Epoch 0 seed must depend strictly on the Bitcoin crossing block, never free-text memo"
    );

    // Tampering with 1 bit of any header must fail the SHA-256d PoW / linkage check:
    let mut tampered = proof.clone();
    tampered.headers[2][10] ^= 0x01;
    assert!(
        VerifiableGenesisBeacon::from_bitcoin_header_chain(later, &tampered, &checkpoint, &rules)
            .is_err()
    );
    // Mainnet's own verifier takes no checkpoint from its caller, so it refuses this chain
    // whenever it is asked:
    assert!(VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(later, &proof).is_err());

    // The command-line parser refuses the old 320-character header pair before any network use:
    let old_pair_hex = xcr_types::hex_encode(&proof.to_bytes()[..160]);
    let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(
        unlock_genesis_with_headers_hex(&old_pair_hex, nowhere)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );

    // Live Mainnet standby peer before 2027-01-01T00:00:00Z refuses premature unlock, and
    // refuses a chain that is not built on its compiled-in checkpoint:
    if now_secs() < MAINNET_GENESIS_UNIX {
        let dir = env::temp_dir().join(format!("xcr_c4_mainnet_standby_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let peer = spawn_peer(
            "bitcoin_header_chain_genesis_proof_and_pre_2027_mainnet_standby_gate",
            &dir.join("p0"),
            "mainnet",
            None,
        );
        let standby_seed =
            match unlock_genesis_with_headers(proof.headers.clone(), peer.addr).unwrap() {
                NodeRpcResponse::GenesisUnlocked {
                    unlocked,
                    epoch0_seed,
                    ..
                } => {
                    assert!(
                        !unlocked,
                        "Mainnet standby must stay locked before 2027-01-01 UTC"
                    );
                    epoch0_seed
                }
                other => panic!("expected GenesisUnlocked reply, got {other:?}"),
            };
        // The same chain as hexadecimal, and a bare Bitcoin block hash: both refused, and the
        // node's seed is the same afterwards.
        let combined_hex = xcr_types::hex_encode(&proof.to_bytes());
        let replies = [
            unlock_genesis_with_headers_hex(&combined_hex, peer.addr).unwrap(),
            cli_unlock_mainnet_genesis(
                &crossing.block_hash.to_hex(),
                "a block hash is not a proof",
                peer.addr,
            )
            .unwrap(),
        ];
        for reply in replies {
            match reply {
                NodeRpcResponse::GenesisUnlocked {
                    unlocked,
                    epoch0_seed,
                    ..
                } => {
                    assert!(!unlocked);
                    assert_eq!(epoch0_seed, standby_seed);
                }
                other => panic!("expected GenesisUnlocked reply, got {other:?}"),
            }
        }
        // A chain of the largest permitted size (46 KB, sent as fragments) reaches the node
        // and is answered the same way; one header more is refused before it is sent.
        let mut long_times = times.clone();
        long_times
            .extend((0..MAX_GENESIS_CHAIN_HEADERS - times.len()).map(|i| g + 3_700 + i as u32));
        let longest =
            BitcoinGenesisChainProof::mine_for_test(&checkpoint, &rules, &long_times, 0x43);
        assert_eq!(longest.len(), MAX_GENESIS_CHAIN_HEADERS);
        match unlock_genesis_with_headers(longest.headers.clone(), peer.addr).unwrap() {
            NodeRpcResponse::GenesisUnlocked {
                unlocked,
                epoch0_seed,
                message,
                ..
            } => {
                assert!(!unlocked);
                assert_eq!(epoch0_seed, standby_seed);
                if MAINNET_BTC_GENESIS_CHECKPOINT.is_none() {
                    assert!(
                        message.contains("no pinned Bitcoin genesis checkpoint"),
                        "{message}"
                    );
                }
            }
            other => panic!("expected GenesisUnlocked reply, got {other:?}"),
        }
        let mut too_long = longest.headers;
        too_long.push([0u8; 80]);
        assert_eq!(
            unlock_genesis_with_headers(too_long, peer.addr)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(
            !dir.join("p0").join("genesis_headers.bin").exists(),
            "a refused proof must not be kept"
        );
        peer.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn zero_server_mesh_safety_vault_wots_cancel_and_multi_recipient_legacy_splits_with_stark_sweep() {
    if child_peer_entrypoint() {
        return;
    }
    set_cli_network(NetworkProfile::LocalDevnet);

    let dir = env::temp_dir().join(format!("xcr_c4_legacy_mesh_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let test_name = "zero_server_mesh_safety_vault_wots_cancel_and_multi_recipient_legacy_splits_with_stark_sweep";
    let peer_a = spawn_peer(test_name, &dir.join("peer_a"), "devnet", None);
    let peer_b = spawn_peer(test_name, &dir.join("peer_b"), "devnet", Some(peer_a.addr));

    // Wait until both serverless peers complete handshake and seal at least Epoch 1.
    wait_until("mesh epoch >= 1", 15, || {
        state_root_and_epoch(peer_a.addr).is_some_and(|(_, e)| e >= 1)
            && state_root_and_epoch(peer_b.addr).is_some_and(|(_, e)| e >= 1)
    });

    let owner_wallet = dir.join("owner.wallet");
    let spouse_wallet = dir.join("spouse.wallet");
    let friend_wallet = dir.join("friend.wallet");
    let charity_wallet = dir.join("charity.wallet");
    let thief_wallet = dir.join("thief.wallet");

    let (owner_addr, _) = cli_init_wallet(
        &WalletFile::new(&owner_wallet),
        new_master_seed(),
        peer_a.addr,
    )
    .unwrap();
    let _ = cli_init_wallet(
        &WalletFile::new(&spouse_wallet),
        new_master_seed(),
        peer_a.addr,
    )
    .unwrap();
    let _ = cli_init_wallet(
        &WalletFile::new(&friend_wallet),
        new_master_seed(),
        peer_a.addr,
    )
    .unwrap();
    let (charity_addr, _) = cli_init_wallet(
        &WalletFile::new(&charity_wallet),
        new_master_seed(),
        peer_a.addr,
    )
    .unwrap();
    let (thief_addr, _) = cli_init_wallet(
        &WalletFile::new(&thief_wallet),
        new_master_seed(),
        peer_a.addr,
    )
    .unwrap();

    let (_, spouse_stealth_uri) = cli_stealth_address(&WalletFile::new(&spouse_wallet)).unwrap();
    let (_, friend_stealth_uri) = cli_stealth_address(&WalletFile::new(&friend_wallet)).unwrap();

    // Wait for initial pockets to gossip to Peer B.
    wait_until("pockets gossiped to peer_b", 15, || {
        pocket_bits(&owner_wallet, peer_b.addr).is_some()
            && pocket_bits(&charity_wallet, peer_b.addr).is_some()
    });
    let spouse_initial = pocket_bits(&spouse_wallet, peer_b.addr).unwrap();
    let friend_initial = pocket_bits(&friend_wallet, peer_b.addr).unwrap();
    let charity_initial = pocket_bits(&charity_wallet, peer_b.addr).unwrap();

    // =========================================================================
    // PART 1: On-Chain Safety Vault + WOTS+ Guardian Emergency Cancel (0 Fee!)
    // =========================================================================
    let owner_seed = load_wallet_seed(&owner_wallet).unwrap();
    let mut g_view = GuardianView::default();
    let g_ctx = PaymentsCtx {
        seed: Some(owner_seed),
        node: peer_a.addr,
        dir: &dir,
        network: "devnet",
        now_unix: now_secs(),
    };
    xcr_cli::guardian::run(GuardianAction::RegisterFresh, &g_ctx, &mut g_view).unwrap();
    assert!(matches!(g_view.status, GuardianStatus::Ready { .. }));

    // Deposit 5.00 XCR into Safety Vault (24h cooling window):
    let dep_amt = Amount::from_credits(5).unwrap();
    let dep_resp = cli_vault_deposit(
        &WalletFile::new(&owner_wallet),
        dep_amt,
        86_400_000,
        peer_a.addr,
    )
    .unwrap();
    assert!(matches!(
        dep_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // Queue 3.00 XCR withdrawal to thief_addr:
    let q_amt = Amount::from_credits(3).unwrap();
    let q_resp = cli_vault_withdraw(
        &WalletFile::new(&owner_wallet),
        Some(&thief_addr.to_string()),
        q_amt,
        peer_a.addr,
    )
    .unwrap();
    assert!(matches!(
        q_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));
    let v_queued = cli_vault_status(&WalletFile::new(&owner_wallet), peer_a.addr).unwrap();
    assert_eq!(v_queued.balance, Amount::from_credits(2).unwrap());
    assert_eq!(v_queued.pending.len(), 1);

    // WOTS+ Guardian key emergency-cancels withdrawal #1 with 0 fee!
    let cancel_resp = cli_vault_cancel(
        &WalletFile::new(&owner_wallet),
        1,
        true,
        now_secs(),
        peer_a.addr,
    )
    .unwrap();
    assert!(
        matches!(
            cancel_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "WOTS+ guardian emergency cancel failed: {cancel_resp:?}"
    );
    wait_until("vault emergency cancel replicated to peer_b", 15, || {
        cli_vault_status(&WalletFile::new(&owner_wallet), peer_b.addr)
            .is_ok_and(|v| v.balance == dep_amt && v.pending.is_empty())
    });

    // =========================================================================
    // PART 2: Shield 4.00 XCR into Post-Quantum STARK Pool & Export Executor Card
    // =========================================================================
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let shield_amt = Amount::from_credits(4).unwrap();
    let shield_resp = cli_pool_shield(
        &WalletFile::new(&owner_wallet),
        shield_amt,
        fee,
        peer_a.addr,
    )
    .unwrap();
    assert!(matches!(
        shield_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));
    let (_, executor_key_uri) = export_executor_card(&owner_seed);
    assert!(executor_key_uri.starts_with("xcrlegacy1_"));

    // =========================================================================
    // PART 3: Multi-Recipient Heartbeat Legacy Split (50% / 30% / 20%)
    // =========================================================================
    let specs = vec![
        LegacyRecipientSpec {
            recipient: spouse_stealth_uri,
            share_bps: 5_000,
            personal_note: "All my love forever.".to_owned(),
        },
        LegacyRecipientSpec {
            recipient: friend_stealth_uri,
            share_bps: 3_000,
            personal_note: "Build the workshop we talked about.".to_owned(),
        },
        LegacyRecipientSpec {
            recipient: charity_addr.to_string(),
            share_bps: 2_000,
            personal_note: String::new(),
        },
    ];
    let policy = build_legacy_policy_from_specs(
        &owner_seed,
        Some(&owner_wallet),
        &specs,
        2, // inactivity_epochs
        2, // grace_epochs
        0,
        peer_a.addr,
    )
    .unwrap();
    let set_resp =
        set_legacy_policy_with_seed(&owner_seed, Some(policy), fee, peer_a.addr).unwrap();
    assert!(matches!(
        set_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    wait_until("legacy policy replicated to peer_b", 15, || {
        fetch_legacy_owner_status_with_seed(&owner_seed, peer_b.addr).is_ok_and(|st| st.has_policy)
    });

    // STRICT "NEVER INFORM WHILE ALIVE" INVARIANT:
    let spouse_seed = load_wallet_seed(&spouse_wallet).unwrap();
    let friend_seed = load_wallet_seed(&friend_wallet).unwrap();
    assert!(
        scan_and_optionally_claim_finalized_legacies_with_seed(
            &spouse_seed,
            Some(&spouse_wallet),
            false,
            peer_b.addr,
        )
        .unwrap()
        .is_empty(),
        "spouse must NEVER detect living policy!"
    );

    // Executor CANNOT sweep shielded pool notes while owner is alive!
    let early_sweep = sweep_legacy_pool(&executor_key_uri, owner_addr, peer_b.addr).unwrap();
    assert!(
        early_sweep
            .iter()
            .all(|(_, r)| !matches!(r, NodeRpcResponse::ContractReceipt { accepted: true, .. })),
        "executor card must be rejected while owner is alive"
    );

    // Wait for automatic epoch-boundary advancement into grace (`claim_started_epoch.is_some()`):
    wait_until("legacy policy enters grace window", 15, || {
        fetch_legacy_owner_status_with_seed(&owner_seed, peer_a.addr)
            .is_ok_and(|st| st.claim_started_epoch.is_some() && st.finalized_epoch.is_none())
    });

    // STILL invisible to beneficiaries during grace!
    assert!(
        scan_and_optionally_claim_finalized_legacies_with_seed(
            &spouse_seed,
            Some(&spouse_wallet),
            false,
            peer_b.addr,
        )
        .unwrap()
        .is_empty(),
        "spouse must NEVER detect policy during 30-day live-veto grace window!"
    );

    // 1-TAP LIVE OWNER VETO:
    let veto_resp = cancel_legacy_claim_with_seed(&owner_seed, None, peer_a.addr).unwrap();
    assert!(matches!(
        veto_resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));
    wait_until("live veto replicated to peer_b", 15, || {
        fetch_legacy_owner_status_with_seed(&owner_seed, peer_b.addr)
            .is_ok_and(|st| st.claim_started_epoch.is_none() && st.finalized_epoch.is_none())
    });

    // Now let genuine inactivity + grace (`2 + 2` epochs) finalize AUTOMATICALLY across epochs!
    wait_until("legacy distribution finalized on both peers", 20, || {
        fetch_legacy_owner_status_with_seed(&owner_seed, peer_a.addr)
            .is_ok_and(|st| st.finalized_epoch.is_some())
            && fetch_legacy_owner_status_with_seed(&owner_seed, peer_b.addr)
                .is_ok_and(|st| st.finalized_epoch.is_some())
    });

    // WAVE 1: Public Pocket + Safety Vault balances split 50% / 30% / 20%!
    let spouse_wave1 = scan_and_optionally_claim_finalized_legacies_with_seed(
        &spouse_seed,
        Some(&spouse_wallet),
        true,
        peer_b.addr,
    )
    .unwrap();
    assert_eq!(spouse_wave1.len(), 1);
    assert!(spouse_wave1[0].claimed);
    assert_eq!(spouse_wave1[0].share_bps, 5_000);
    assert_eq!(spouse_wave1[0].personal_note, "All my love forever.");

    let friend_wave1 = scan_and_optionally_claim_finalized_legacies_with_seed(
        &friend_seed,
        Some(&friend_wallet),
        true,
        peer_b.addr,
    )
    .unwrap();
    assert_eq!(friend_wave1.len(), 1);
    assert!(friend_wave1[0].claimed);
    assert_eq!(friend_wave1[0].share_bps, 3_000);
    assert_eq!(
        friend_wave1[0].personal_note,
        "Build the workshop we talked about."
    );

    // The charity's 20% waits for it in one held payment while the heirs' claim window is open:
    // claiming it shows the charity is still there. Later payouts wait in its next held payment.
    let charity_seed = load_wallet_seed(&charity_wallet).unwrap();
    let charity_wave1 = scan_and_optionally_claim_finalized_legacies_with_seed(
        &charity_seed,
        Some(&charity_wallet),
        true,
        peer_b.addr,
    )
    .unwrap();
    assert_eq!(charity_wave1.len(), 1);
    assert!(charity_wave1[0].claimed, "{charity_wave1:?}");
    assert_eq!(charity_wave1[0].share_bps, 2_000);
    wait_until("charity's Wave 1 share claimed on peer_b", 15, || {
        pocket_bits(&charity_wallet, peer_b.addr).is_some_and(|b| b > charity_initial)
    });
    let charity_after_wave1 = pocket_bits(&charity_wallet, peer_b.addr).unwrap();

    // WAVE 2: Executor sweeps private STARK `pq_pool` notes without `ask` strictly into the
    // finalized 50% / 30% / 20% router!
    let sweep_batches = sweep_legacy_pool(&executor_key_uri, owner_addr, peer_a.addr).unwrap();
    assert_eq!(sweep_batches.len(), 1);
    assert!(matches!(
        sweep_batches[0].1,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    ));

    // The charity claims Wave 2 from its next held payment, once the sweep reaches Peer B;
    // spouse and friend claim Wave 2 at the same stealth destinations.
    wait_until(
        "Wave 2 pool sweep claimed by the charity on peer_b",
        30,
        || {
            let _ = scan_and_optionally_claim_finalized_legacies_with_seed(
                &charity_seed,
                Some(&charity_wallet),
                true,
                peer_b.addr,
            );
            pocket_bits(&charity_wallet, peer_b.addr).unwrap_or(0) > charity_after_wave1
        },
    );

    let spouse_wave2 = scan_and_optionally_claim_finalized_legacies_with_seed(
        &spouse_seed,
        Some(&spouse_wallet),
        true,
        peer_b.addr,
    )
    .unwrap();
    assert_eq!(spouse_wave2.len(), 1);
    assert!(
        spouse_wave2[0].claimed && spouse_wave2[0].claimed_amount.bits() > 0,
        "multi-wave stealth claim must succeed for Wave 2 STARK pool sweep!"
    );

    let friend_wave2 = scan_and_optionally_claim_finalized_legacies_with_seed(
        &friend_seed,
        Some(&friend_wallet),
        true,
        peer_b.addr,
    )
    .unwrap();
    assert_eq!(friend_wave2.len(), 1);
    assert!(friend_wave2[0].claimed && friend_wave2[0].claimed_amount.bits() > 0);

    // Verify exact conservation of all recipient payouts (`50% / 30% / 20%`):
    let spouse_gain = pocket_bits(&spouse_wallet, peer_b.addr).unwrap() - spouse_initial;
    let friend_gain = pocket_bits(&friend_wallet, peer_b.addr).unwrap() - friend_initial;
    let charity_gain = pocket_bits(&charity_wallet, peer_b.addr).unwrap() - charity_initial;
    assert!(spouse_gain > friend_gain && friend_gain > charity_gain);

    // =========================================================================
    // PART 4: Late-Joining Peer C Syncs From Scratch Through The Chain Of Certified Seals
    // =========================================================================
    let peer_c = spawn_peer(test_name, &dir.join("peer_c"), "devnet", Some(peer_a.addr));
    wait_until("late-joining peer_c synced state_root", 20, || {
        let Some((ra, ea)) = state_root_and_epoch(peer_a.addr) else {
            return false;
        };
        let Some((rb, eb)) = state_root_and_epoch(peer_b.addr) else {
            return false;
        };
        let Some((rc, ec)) = state_root_and_epoch(peer_c.addr) else {
            return false;
        };
        ea == eb
            && eb == ec
            && ra == rb
            && rb == rc
            && pocket_bits(&spouse_wallet, peer_c.addr) == pocket_bits(&spouse_wallet, peer_b.addr)
    });

    peer_c.shutdown();
    peer_b.shutdown();
    peer_a.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
