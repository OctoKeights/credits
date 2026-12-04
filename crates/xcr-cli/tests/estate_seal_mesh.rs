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

//! End-to-end estate seal on real mesh peers, driving the real `xcr-cli` binary for every step a
//! person takes (`estate-seal-split`, `-inspect`, `-combine`, `-claim`):
//!
//! 1. An owner with shielded pool notes and a Legacy Split plan splits the estate kit into
//!    2-of-3 guardian cards and then disappears (the wallet file is deleted). The plan runs its
//!    inactivity and grace windows; heirs holding two cards claim, the shielded notes are swept
//!    into the plan's recipients, and the recipients collect.
//! 2. While the owner is alive, and again during the grace window, two cards open the kit but
//!    the chain refuses every sweep made with them.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use xcr_cli::WalletFile;
use xcr_cli::estate_seal::{
    EstateStage, claim_estate_seal, fetch_estate_stage, open_estate_seal,
    read_estate_cards_argument, write_estate_card_files,
};
use xcr_cli::pq_wallet::{cli_pool_scan, cli_pool_shield, cli_pool_unshield, scan_pool};
use xcr_cli::vault_and_legacy_cli::{
    LegacyRecipientSpec, build_legacy_policy_from_specs, cancel_legacy_claim_with_seed,
    export_executor_card, fetch_legacy_owner_status_with_seed,
    scan_and_optionally_claim_finalized_legacies_with_seed, set_legacy_policy_with_seed,
    sweep_legacy_pool,
};
use xcr_cli::{
    cli_get_balance, cli_get_status, cli_init_wallet, cli_shutdown_daemon, cli_stealth_address,
    load_wallet_seed, set_cli_network,
};
use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_net::NodeRpcResponse;
use xcr_node::{MeshPeerConfig, run_mesh_peer};
use xcr_sdk::new_master_seed;
use xcr_stark::pool::LegacySweepKey;
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS, split_bits_by_bps};

const ENV_MESH_DIR: &str = "XCR_TEST_ESTATE_SEAL_MESH_DIR";
const ENV_MESH_SEED: &str = "XCR_TEST_ESTATE_SEAL_MESH_SEED";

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
    let seed_peers = env::var(ENV_MESH_SEED)
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.parse().unwrap()])
        .unwrap_or_default();
    let net = NetworkProfile::LocalDevnet;
    run_mesh_peer(MeshPeerConfig {
        network: net,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: PathBuf::from(dir),
        seed_peers,
        min_quorum_peers: 1,
        epoch_interval: Duration::from_millis(900),
        rules: Some(RuleSchedule::for_network(net)),
    })
    .unwrap();
    true
}

fn spawn_peer(test_name: &str, dir: &Path, seed: Option<SocketAddr>) -> PeerGuard {
    fs::create_dir_all(dir).unwrap();
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(ENV_MESH_DIR, dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Some(s) = seed {
        cmd.env(ENV_MESH_SEED, s.to_string());
    }
    let mut child = cmd.spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut guard = PeerGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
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

fn epoch(node: SocketAddr) -> Option<u64> {
    match cli_get_status(node).ok()? {
        NodeRpcResponse::Status { epoch, .. } | NodeRpcResponse::NetworkTelemetry { epoch, .. } => {
            Some(epoch.0)
        }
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

fn accepted(resp: &NodeRpcResponse) -> bool {
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

fn refusal(resp: &NodeRpcResponse) -> &str {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Value of the unspent shielded notes that the viewing half of a legacy sweep key shows, and
/// the pool's whole balance.
fn seen_with_legacy_key(key_uri: &str, node: SocketAddr) -> (u64, Amount) {
    let key = LegacySweepKey::from_uri(key_uri).unwrap();
    let view = scan_pool(node, &key.fvk.incoming, Some(&key.fvk.nk), None).unwrap();
    (view.unspent_value(), view.pool_balance)
}

/// Runs `xcr-cli <args> --devnet --node <node>` and returns `(succeeded, stdout, stderr)`.
fn try_cli(node: SocketAddr, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_xcr-cli"))
        .args(args)
        .arg("--devnet")
        .arg("--node")
        .arg(node.to_string())
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn cli(node: SocketAddr, args: &[&str]) -> String {
    let (ok, stdout, stderr) = try_cli(node, args);
    assert!(ok, "xcr-cli {args:?} failed: {stderr}\n{stdout}");
    stdout
}

/// Two mesh peers past their first epoch, and a scratch folder.
fn start_mesh(test_name: &str, tag: &str) -> (PathBuf, PeerGuard, PeerGuard) {
    set_cli_network(NetworkProfile::LocalDevnet);
    let dir = env::temp_dir().join(format!("xcr_estate_seal_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let peer_a = spawn_peer(test_name, &dir.join("peer_a"), None);
    let peer_b = spawn_peer(test_name, &dir.join("peer_b"), Some(peer_a.addr));
    wait_until("mesh epoch >= 1", 20, || {
        epoch(peer_a.addr).is_some_and(|e| e >= 1) && epoch(peer_b.addr).is_some_and(|e| e >= 1)
    });
    (dir, peer_a, peer_b)
}

/// Saves a plan paying `spouse` (stealth, with a note) 60% and `charity` (a Pocket) 40%.
fn set_plan(
    owner_wallet: &Path,
    spouse_stealth_uri: &str,
    charity: Address,
    inactivity_epochs: u64,
    grace_epochs: u64,
    node: SocketAddr,
) {
    let seed = load_wallet_seed(owner_wallet).unwrap();
    let specs = vec![
        LegacyRecipientSpec {
            recipient: spouse_stealth_uri.to_owned(),
            share_bps: 6_000,
            personal_note: "All my love forever.".to_owned(),
        },
        LegacyRecipientSpec {
            recipient: charity.to_string(),
            share_bps: 4_000,
            personal_note: String::new(),
        },
    ];
    let policy = build_legacy_policy_from_specs(
        &seed,
        Some(owner_wallet),
        &specs,
        inactivity_epochs,
        grace_epochs,
        0,
        node,
    )
    .unwrap();
    let resp = set_legacy_policy_with_seed(
        &seed,
        Some(policy),
        Amount::from_bits(MIN_BASE_FEE_BITS),
        node,
    )
    .unwrap();
    assert!(accepted(&resp), "legacy plan refused: {resp:?}");
}

#[test]
fn guardian_cards_carry_an_estate_from_split_to_pool_sweep() {
    if child_peer_entrypoint() {
        return;
    }
    let test_name = "guardian_cards_carry_an_estate_from_split_to_pool_sweep";
    let (dir, peer_a, peer_b) = start_mesh(test_name, "claim");
    let node = peer_a.addr;

    let owner_wallet = dir.join("owner.wallet");
    let spouse_wallet = dir.join("spouse.wallet");
    let charity_wallet = dir.join("charity.wallet");
    let (owner_addr, _) =
        cli_init_wallet(&WalletFile::new(&owner_wallet), new_master_seed(), node).unwrap();
    let _ = cli_init_wallet(&WalletFile::new(&spouse_wallet), new_master_seed(), node).unwrap();
    let (charity_addr, _) =
        cli_init_wallet(&WalletFile::new(&charity_wallet), new_master_seed(), node).unwrap();
    let (_, spouse_stealth_uri) = cli_stealth_address(&WalletFile::new(&spouse_wallet)).unwrap();
    wait_until("pockets gossiped to peer_b", 20, || {
        pocket_bits(&owner_wallet, peer_b.addr).is_some()
            && pocket_bits(&charity_wallet, peer_b.addr).is_some()
    });
    let charity_initial = pocket_bits(&charity_wallet, node).unwrap();

    // The owner holds shielded notes: two of them, so the sweep has more than one to find.
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    for credits in [3, 1] {
        let resp = cli_pool_shield(
            &WalletFile::new(&owner_wallet),
            Amount::from_credits(credits).unwrap(),
            fee,
            node,
        )
        .unwrap();
        assert!(accepted(&resp), "shield refused: {resp:?}");
    }
    let shielded = cli_pool_scan(&WalletFile::new(&owner_wallet), node)
        .unwrap()
        .unspent_value();
    assert_eq!(
        shielded,
        Amount::from_credits(4).unwrap().bits() - 2 * fee.bits()
    );

    // The owner saves the plan and splits the estate into 2-of-3 guardian cards, one file each.
    // The windows are a few epochs: long enough for the split to see the living plan.
    set_plan(&owner_wallet, &spouse_stealth_uri, charity_addr, 6, 3, node);
    let cards_dir = dir.join("cards");
    let split_out = cli(
        node,
        &[
            "estate-seal-split",
            "--wallet",
            &owner_wallet.display().to_string(),
            "--threshold",
            "2",
            "--shares",
            "3",
            "--memo",
            "The deeds are with Mr Hale.",
            "--out",
            &cards_dir.display().to_string(),
        ],
    );
    assert!(
        split_out.contains("any 2 together open the estate"),
        "{split_out}"
    );
    assert!(
        split_out.contains("Legacy Plan      : on chain"),
        "{split_out}"
    );
    let (_, executor_key_uri) = export_executor_card(&load_wallet_seed(&owner_wallet).unwrap());
    let owner_text = owner_addr.to_string();
    // Nothing the owner's terminal showed, and nothing on any card, names the account or key.
    assert!(!split_out.contains(&owner_text) && !split_out.contains("xcrlegacy1_"));
    let mut card_files: Vec<PathBuf> = fs::read_dir(&cards_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    card_files.sort();
    assert_eq!(card_files.len(), 3);
    for file in &card_files {
        let text = fs::read_to_string(file).unwrap();
        assert!(!text.contains(&owner_text) && !text.contains("xcrlegacy1_"));
        assert!(
            text.contains("xcrpart1_"),
            "a card prints as QR-sized parts"
        );
    }
    let at = |i: usize| format!("@{}", card_files[i].display());

    // A guardian can check a card without opening anything.
    let inspect = cli(node, &["estate-seal-inspect", "--cards", &at(1)]);
    assert!(
        inspect.contains("card #2 of 3 (any 2 open the estate)"),
        "{inspect}"
    );
    assert!(!inspect.contains(&owner_text));

    // The owner is gone: no wallet file, no seed. Only the cards remain.
    let owner_public = pocket_bits(&owner_wallet, node).unwrap();
    fs::remove_file(&owner_wallet).unwrap();

    // One card opens nothing.
    let (ok, _, err) = try_cli(node, &["estate-seal-combine", "--cards", &at(0)]);
    assert!(
        !ok && err.contains("need at least 2 estate guardian cards"),
        "{err}"
    );
    let (ok, _, err) = try_cli(node, &["estate-seal-claim", "--cards", &at(2)]);
    assert!(
        !ok && err.contains("need at least 2 estate guardian cards"),
        "{err}"
    );

    // Two heirs bring cards #1 and #3 and keep asking. The epoch seals begin the claim and
    // finalize the plan on their own; until then each run only learns "not finalized", and
    // once the plan has finalized the run sweeps the shielded notes.
    let two_cards = format!("{},{}", at(0), at(2));
    let mut runs: Vec<String> = Vec::new();
    wait_until("heirs' claim to finalize and sweep", 60, || {
        let out = cli(node, &["estate-seal-claim", "--cards", &two_cards]);
        let done = out.contains("Plan Is Now     : finalized");
        runs.push(out);
        if !done {
            thread::sleep(Duration::from_millis(250));
        }
        done
    });
    let last = runs.last().unwrap();
    for early in &runs[..runs.len() - 1] {
        assert!(
            !early.contains("Pool Sweep") && !early.contains("Swept From Pool"),
            "nothing may be swept before the plan has finalized:\n{early}"
        );
    }
    assert!(
        last.contains(&format!("Owner Account   : {owner_addr}")),
        "{last}"
    );
    assert!(last.contains("The deeds are with Mr Hale."), "{last}");
    assert!(last.contains("Pool Sweep #1"), "{last}");
    // Two notes go in one sweep, which pays its own fee out of them.
    let swept = Amount::from_bits(shielded - fee.bits());
    assert!(
        last.contains(&format!("Swept From Pool : {}", swept.format_symbolic())),
        "{last}"
    );

    // The kit the cards open is exactly the executor card the owner's wallet would have
    // exported, and with it the owner's notes now all show as spent and the pool is empty.
    let cards = read_estate_cards_argument(&two_cards).unwrap();
    let opened = open_estate_seal(&cards).unwrap();
    assert_eq!(opened.owner, owner_addr);
    assert_eq!(opened.legacy_key_uri, executor_key_uri);
    assert_eq!(
        seen_with_legacy_key(&opened.legacy_key_uri, node),
        (0, Amount::ZERO)
    );

    // Claiming again finds nothing more to do and changes nothing.
    let again = claim_estate_seal(&cards, node).unwrap();
    assert!(matches!(again.stage_before, EstateStage::Finalized { .. }));
    assert!(again.sweeps.is_empty());
    assert_eq!(again.swept_total(), Amount::ZERO);

    // The recipients collect exactly 60% / 40% of the public balance and of the sweep: the
    // charity claims its share, which waits for it in one held payment while the heirs' claim
    // window is open (claiming shows it is still there), and the spouse finds the gift and its
    // note.
    let public = split_bits_by_bps(owner_public, &[6_000, 4_000]).unwrap();
    let pool = split_bits_by_bps(swept.bits(), &[6_000, 4_000]).unwrap();
    let charity_seed = load_wallet_seed(&charity_wallet).unwrap();
    let charity_share = scan_and_optionally_claim_finalized_legacies_with_seed(
        &charity_seed,
        Some(&charity_wallet),
        true,
        peer_b.addr,
    )
    .unwrap();
    assert_eq!(charity_share.len(), 1);
    assert!(charity_share[0].claimed, "{charity_share:?}");
    assert_eq!(charity_share[0].share_bps, 4_000);
    assert_eq!(charity_share[0].claimed_amount.bits(), public[1] + pool[1]);
    wait_until("charity paid on peer_b", 20, || {
        pocket_bits(&charity_wallet, peer_b.addr)
            .is_some_and(|b| b >= charity_initial + public[1] + pool[1])
    });
    assert_eq!(
        pocket_bits(&charity_wallet, peer_b.addr).unwrap(),
        charity_initial + public[1] + pool[1]
    );
    let spouse_seed = load_wallet_seed(&spouse_wallet).unwrap();
    let gifts = scan_and_optionally_claim_finalized_legacies_with_seed(
        &spouse_seed,
        Some(&spouse_wallet),
        true,
        peer_b.addr,
    )
    .unwrap();
    assert_eq!(gifts.len(), 1);
    assert_eq!(gifts[0].deceased_owner, owner_addr);
    assert_eq!(gifts[0].personal_note, "All my love forever.");
    assert!(gifts[0].claimed);
    // One stealth claim collects both waves and pays the base fee.
    assert_eq!(
        gifts[0].claimed_amount.bits(),
        public[0] + pool[0] - fee.bits()
    );

    peer_b.shutdown();
    peer_a.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn guardian_cards_cannot_sweep_or_claim_before_the_plan_finalizes() {
    if child_peer_entrypoint() {
        return;
    }
    let test_name = "guardian_cards_cannot_sweep_or_claim_before_the_plan_finalizes";
    let (dir, peer_a, peer_b) = start_mesh(test_name, "alive");
    let node = peer_a.addr;

    let owner_wallet = dir.join("owner.wallet");
    let spouse_wallet = dir.join("spouse.wallet");
    let charity_wallet = dir.join("charity.wallet");
    let (owner_addr, _) =
        cli_init_wallet(&WalletFile::new(&owner_wallet), new_master_seed(), node).unwrap();
    let _ = cli_init_wallet(&WalletFile::new(&spouse_wallet), new_master_seed(), node).unwrap();
    let (charity_addr, _) =
        cli_init_wallet(&WalletFile::new(&charity_wallet), new_master_seed(), node).unwrap();
    let (_, spouse_stealth_uri) = cli_stealth_address(&WalletFile::new(&spouse_wallet)).unwrap();
    wait_until("pockets gossiped to peer_b", 20, || {
        pocket_bits(&owner_wallet, peer_b.addr).is_some()
            && pocket_bits(&charity_wallet, peer_b.addr).is_some()
    });
    let charity_initial = pocket_bits(&charity_wallet, node).unwrap();
    let owner_seed = load_wallet_seed(&owner_wallet).unwrap();

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let resp = cli_pool_shield(
        &WalletFile::new(&owner_wallet),
        Amount::from_credits(4).unwrap(),
        fee,
        node,
    )
    .unwrap();
    assert!(accepted(&resp), "shield refused: {resp:?}");
    let shielded = cli_pool_scan(&WalletFile::new(&owner_wallet), node)
        .unwrap()
        .unspent_value();
    assert_eq!(
        shielded,
        Amount::from_credits(4).unwrap().bits() - fee.bits()
    );

    // A living owner: the inactivity window is far away.
    set_plan(
        &owner_wallet,
        &spouse_stealth_uri,
        charity_addr,
        100_000,
        40,
        node,
    );
    let (_, cards) =
        xcr_cli::estate_seal::cli_estate_seal_split(&WalletFile::new(&owner_wallet), 2, 3, "")
            .unwrap();
    let files = write_estate_card_files(&dir.join("cards"), &cards).unwrap();
    let two_cards = format!("@{},@{}", files[1].display(), files[2].display());

    // Two guardians collude and combine their cards while the owner is alive.
    let combined = cli(node, &["estate-seal-combine", "--cards", &two_cards]);
    assert!(
        combined.contains(&format!("Owner Account     : {owner_addr}")),
        "{combined}"
    );
    let key_uri = combined
        .split_whitespace()
        .find(|w| w.starts_with("xcrlegacy1_"))
        .expect("the opened kit shows the legacy sweep key")
        .to_owned();

    // What they gain, stated plainly: the key lets them VIEW the owner's shielded notes.
    assert_eq!(seen_with_legacy_key(&key_uri, node).0, shielded);

    // What they do not gain: the chain refuses the sweep. (Claims begin and plans finalize
    // only at epoch seals, by the chain's own clock: there is no request a guardian could send.)
    let assert_nothing_moves = |why: &str| {
        let sweeps = sweep_legacy_pool(&key_uri, owner_addr, node).unwrap();
        assert_eq!(sweeps.len(), 1, "{why}: one sweep is attempted and refused");
        assert!(
            refusal(&sweeps[0].1).contains("LegacySplitPolicy has not finalized"),
            "{why}: {:?}",
            sweeps[0].1
        );
        assert_eq!(
            seen_with_legacy_key(&key_uri, node).0,
            shielded,
            "{why}: the owner's notes are untouched"
        );
        assert_eq!(
            pocket_bits(&charity_wallet, node).unwrap(),
            charity_initial,
            "{why}: no recipient was paid"
        );
    };
    assert_nothing_moves("owner alive");
    // The claim command learns only that the plan has not finalized, and sends nothing.
    let claim_out = cli(node, &["estate-seal-claim", "--cards", &two_cards]);
    assert!(
        claim_out.contains("Plan Is Now     : not finalized"),
        "{claim_out}"
    );
    assert!(!claim_out.contains("Pool Sweep"), "{claim_out}");

    // The owner shortens the inactivity window and falls silent. A claim begins, and through
    // the whole grace window (40 epochs) the cards still move nothing.
    set_plan(
        &owner_wallet,
        &spouse_stealth_uri,
        charity_addr,
        2,
        40,
        node,
    );
    // Only the owner's signed status query shows the claim; the cards see "not finalized".
    wait_until("the claim to begin", 30, || {
        fetch_legacy_owner_status_with_seed(&owner_seed, node)
            .is_ok_and(|st| st.claim_started_epoch.is_some())
    });
    assert_nothing_moves("in grace");
    let in_grace = claim_estate_seal(&cards[..2], node).unwrap();
    assert!(matches!(in_grace.stage_before, EstateStage::NotFinalized));
    assert!(matches!(in_grace.stage_after, EstateStage::NotFinalized));
    assert!(in_grace.sweeps.is_empty());

    // The owner is alive after all: one veto ends the claim, and the owner still spends the
    // very notes the guardians could see, which they never could.
    let veto = cancel_legacy_claim_with_seed(&owner_seed, None, node).unwrap();
    assert!(accepted(&veto), "{veto:?}");
    let st = fetch_legacy_owner_status_with_seed(&owner_seed, node).unwrap();
    assert!(st.claim_started_epoch.is_none() && st.finalized_epoch.is_none());
    assert!(matches!(
        fetch_estate_stage(&owner_addr, node).unwrap(),
        EstateStage::NotFinalized
    ));
    let spend = cli_pool_unshield(
        &WalletFile::new(&owner_wallet),
        owner_addr,
        Amount::from_credits(1).unwrap(),
        fee,
        node,
    )
    .unwrap();
    assert!(
        accepted(&spend),
        "the owner's own spend was refused: {spend:?}"
    );

    peer_b.shutdown();
    peer_a.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
