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

//! Silent guardian SOS end to end, through the real `xcr-cli` binary on a real daemon process.
//!
//! An owner with a decoy wallet and a Safety Vault in it enrols two guardians. Opened with the
//! duress PIN, the wallet is told to withdraw from the vault to a thief: the withdrawal is
//! really queued, the guardians' watch cancels it long before it unlocks, and nothing the
//! duress PIN can show or the device holds says an SOS went out. A forged SOS, a replayed one
//! and a stale one cancel nothing.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::co_pilot::{cli_co_pilot_path_for, load_book};
use xcr_cli::duress_pin::set_duress_pin;
use xcr_cli::silent_sos::{
    SOS_CARRIER_AMOUNT, SOS_COURIER_FLOAT, add_ward, courier_balance, enrol_guardian,
    guardian_book, sos_carrier_fee, sos_cost, sos_guard_book_path, sos_kit_path,
};
use xcr_cli::vault_and_legacy_cli::{
    fetch_vault_state, vault_emergency_cancel_with_seed, vault_queue_withdrawal_with_seed,
};
use xcr_cli::{
    cli_init_wallet, cli_keys_seed, cli_scan_and_claim_stealth_v2,
    cli_send_bulletproof_payment_with_memo_with_seed, cli_shutdown_daemon, cli_stealth_address,
    load_wallet_seed,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::silent_sos::{AlertState, SOS_FRESHNESS_SECS, SosMessage, SosReason};
use xcr_sdk::{SOS_KIT_FILE_LEN, SOS_PACK_PREFIX};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_SILENT_SOS_DAEMON_DATADIR";
const PASSWORD: &str = "correct horse";
const PIN: &str = "2580";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl DaemonGuard {
    fn wait_clean_exit(mut self) {
        if let Some(mut c) = self.child.take() {
            assert!(c.wait().unwrap().success());
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_daemon(data_dir: &Path) -> DaemonGuard {
    // The client side of this test signs for the devnet the daemon runs.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("--exact")
        .arg("silent_sos_cancels_a_forced_withdrawal_and_leaves_no_trace")
        .arg("--nocapture")
        .env(CHILD_DAEMON_ENV, data_dir.as_os_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut guard = DaemonGuard {
        child: Some(child),
        _stdout: None,
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(reader.read_line(&mut line).unwrap() > 0, "daemon exited");
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn balance(addr: Address, node: SocketAddr) -> Amount {
    match rpc_call(
        node,
        &NodeRpcRequest::GetPocket { address: addr },
        Duration::from_secs(8),
    )
    .unwrap()
    {
        NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            ..
        } => balance,
        NodeRpcResponse::PocketInfo { found: false, .. } => Amount::ZERO,
        other => panic!("unexpected {other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn hex(a: Address) -> String {
    xcr_sdk::hex_encode(a.as_bytes())
}

/// Runs `xcr-cli <args> --wallet <wallet> --node <node> [--password-stdin]`, piping `password`
/// in when there is one, and returns `(succeeded, stdout, stderr)`.
fn run_cli(
    wallet: &Path,
    node: SocketAddr,
    password: Option<&str>,
    args: &[&str],
) -> (bool, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_xcr-cli"));
    cmd.args(args)
        .arg("--devnet")
        .arg("--wallet")
        .arg(wallet)
        .arg("--node")
        .arg(node.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if password.is_some() {
        cmd.arg("--password-stdin").stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(p) = password {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{p}\n").as_bytes())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A wallet with no password: a guardian, the thief, a stranger.
struct Device {
    wallet: PathBuf,
    dir: PathBuf,
    node: SocketAddr,
}

impl Device {
    fn new(root: &Path, name: &str, node: SocketAddr) -> Self {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("credit.wallet");
        cli_init_wallet(&WalletFile::new(&wallet), xcr_sdk::new_master_seed(), node).unwrap();
        Self { wallet, dir, node }
    }

    fn seed(&self) -> [u8; 32] {
        load_wallet_seed(&self.wallet).unwrap()
    }

    fn address(&self) -> Address {
        xcr_sdk::pocket_keypair(&self.seed()).address()
    }

    fn private_address(&self) -> String {
        cli_stealth_address(&WalletFile::new(&self.wallet))
            .unwrap()
            .1
    }

    fn cli(&self, args: &[&str]) -> String {
        let (ok, stdout, stderr) = run_cli(&self.wallet, self.node, None, args);
        assert!(ok, "xcr-cli {args:?} failed: {stderr}\n{stdout}");
        stdout
    }

    fn file(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }
}

/// A wallet file with a password and a duress PIN: the real wallet and its decoy, both on chain.
struct Owner {
    wallet: PathBuf,
    dir: PathBuf,
    node: SocketAddr,
    real_seed: [u8; 32],
    decoy_seed: [u8; 32],
}

impl Owner {
    fn new(root: &Path, name: &str, node: SocketAddr) -> Self {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("credit.wallet");
        let real = xcr_sdk::new_master_seed();
        fs::write(
            &wallet,
            xcr_sdk::seal_paired_wallet(&real, PASSWORD).unwrap(),
        )
        .unwrap();
        let decoy = set_duress_pin(&wallet, PASSWORD, PIN, None).unwrap();
        let owner = Self {
            wallet,
            dir,
            node,
            real_seed: cli_keys_seed(&real),
            decoy_seed: cli_keys_seed(&decoy),
        };
        for seed in [&owner.real_seed, &owner.decoy_seed] {
            let kp = xcr_sdk::pocket_keypair(seed);
            let (address, public_key, signature) =
                xcr_sdk::sign_pocket_registration(&xcr_wallet::cli_chain(), seed, xcr(25), xcr(20));
            rpc_call(
                node,
                &NodeRpcRequest::RegisterPocket {
                    address,
                    public_key,
                    grant_from_miner: xcr(20),
                    daily_limit: xcr(25),
                    signature,
                },
                Duration::from_secs(8),
            )
            .unwrap();
            assert_eq!(balance(kp.address(), node), xcr(20));
        }
        owner
    }

    fn decoy_address(&self) -> Address {
        xcr_sdk::pocket_keypair(&self.decoy_seed).address()
    }

    fn try_as(&self, password: &str, args: &[&str]) -> (bool, String, String) {
        run_cli(&self.wallet, self.node, Some(password), args)
    }

    /// With the real password.
    fn real(&self, args: &[&str]) -> String {
        let (ok, stdout, stderr) = self.try_as(PASSWORD, args);
        assert!(ok, "xcr-cli {args:?} failed: {stderr}\n{stdout}");
        stdout
    }

    /// With the duress PIN: what someone standing over the owner sees.
    fn duress(&self, args: &[&str]) -> String {
        let (ok, stdout, stderr) = self.try_as(PIN, args);
        assert!(ok, "xcr-cli {args:?} failed: {stderr}\n{stdout}");
        assert!(stderr.is_empty(), "{stderr}");
        stdout
    }

    /// The names of the files beside the wallet.
    fn files(&self) -> BTreeSet<String> {
        fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn kit_bytes(&self) -> Vec<u8> {
        fs::read(sos_kit_path(&self.wallet)).unwrap()
    }
}

/// The labels of a command's output lines (the text before the first colon), in order.
fn labels(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|l| l.split(':').next().unwrap_or("").trim().to_owned())
        .collect()
}

fn says_nothing_of_sos(text: &str) {
    let lower = text.to_lowercase();
    for word in ["sos", "guardian", "duress", "alarm", "decoy"] {
        assert!(!lower.contains(word), "`{word}` in: {text}");
    }
}

fn pending_ids(owner: &Address, node: SocketAddr) -> Vec<u64> {
    fetch_vault_state(node, owner)
        .unwrap()
        .pending
        .iter()
        .map(|(id, ..)| *id)
        .collect()
}

/// Sends `memo` to `to` as the note of a private payment from `from`: what any stranger can do.
fn send_note(from: &Device, to: &Device, memo: &str) {
    let resp = cli_send_bulletproof_payment_with_memo_with_seed(
        &from.seed(),
        to.private_address().as_bytes(),
        SOS_CARRIER_AMOUNT,
        sos_carrier_fee(),
        memo,
        from.node,
    )
    .unwrap();
    assert!(
        matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. }),
        "{resp:?}"
    );
}

#[test]
fn silent_sos_cancels_a_forced_withdrawal_and_leaves_no_trace() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_silent_sos_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    let sam = Owner::new(&dir, "sam", node);
    // The same kind of wallet with no guardians: what Sam's must be indistinguishable from.
    let twin = Owner::new(&dir, "twin", node);
    let ana = Device::new(&dir, "ana", node);
    let ben = Device::new(&dir, "ben", node);
    let thief = Device::new(&dir, "thief", node);
    let mallory = Device::new(&dir, "mallory", node);
    let vault = sam.decoy_address();

    // --- Both decoys keep 10 XCR in a Safety Vault with the default day of cooling time. ---
    for o in [&sam, &twin] {
        let out = o.duress(&["vault-deposit", "--amount", "10"]);
        assert!(out.contains("Safety Vault Deposit : true"), "{out}");
        let v = fetch_vault_state(node, &o.decoy_address()).unwrap();
        assert_eq!(v.balance, xcr(10));
        assert_eq!(v.timelock_ms, 86_400_000);
    }

    // The twin's vault has been used before, as a decoy's should be: one withdrawal queued and
    // cancelled. (Sam's will have been too, by the time the guardians are enrolled.)
    twin.duress(&["vault-withdraw", "--amount", "1"]);
    twin.duress(&["vault-cancel", "--id", "1"]);
    assert!(pending_ids(&twin.decoy_address(), node).is_empty());

    // --- Setting up needs the real password and the duress PIN together. ---
    let ana_pack = ana.file("from_sam.txt");
    let enrol_ana = [
        "sos-enrol",
        "--to",
        &ana.private_address(),
        "--name",
        "Ana",
        "--as",
        "Sam",
        "--tickets",
        "4",
        "--duress-pin",
        PIN,
        "--out",
        &ana_pack,
    ];
    // Opened with the duress PIN, the wallet refuses in the words a wallet with no decoy uses.
    let (ok, _, as_decoy) = sam.try_as(PIN, &enrol_ana);
    assert!(!ok && !Path::new(&ana_pack).exists(), "{as_decoy}");
    let (ok, _, wrong_pin) = sam.try_as(PASSWORD, &["sos-status", "--duress-pin", "0000"]);
    assert!(!ok);
    assert_eq!(as_decoy, wrong_pin);
    // Refused, and nothing enrolled: the file beside the wallet is the random one every wallet has.
    assert!(
        xcr_cli::silent_sos::kit(&sos_kit_path(&sam.wallet), &sam.decoy_seed)
            .guardians
            .is_empty()
    );
    assert_eq!(sam.kit_bytes().len(), SOS_KIT_FILE_LEN);

    let real_address = xcr_sdk::pocket_keypair(&sam.real_seed).address();
    // The decoy's vault has been used before: one withdrawal was queued and cancelled in calm
    // times, so number 1 is gone and appears in no list.
    for step in [
        vault_queue_withdrawal_with_seed(
            &sam.decoy_seed,
            vault,
            Amount::from_bits(1),
            sos_carrier_fee(),
            node,
        ),
        vault_emergency_cancel_with_seed(&sam.decoy_seed, 1, None, node),
    ] {
        assert!(
            matches!(
                step,
                Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. })
            ),
            "{step:?}"
        );
    }
    let out = sam.real(&enrol_ana);
    // Nobody said where the cancellations start: the wallet read the vault's next withdrawal
    // number from the network, which is 2, and queued nothing to learn it.
    assert!(out.contains("withdrawals #2 to #5"), "{out}");
    let v = fetch_vault_state(node, &vault).unwrap();
    assert!(v.pending.is_empty() && v.balance == xcr(10), "{v:?}");
    assert!(out.contains(&hex(vault)), "{out}");
    // The real wallet filled the courier that will pay for the SOS payments; the decoy's own
    // balance had no part in it.
    assert!(out.contains("Courier        : filled"), "{out}");
    let (courier, held) = courier_balance(&sam.decoy_seed, node).unwrap();
    assert!(courier != vault && courier != real_address);
    assert_eq!(held.bits(), SOS_COURIER_FLOAT.bits() - fee.bits());
    assert_eq!(
        balance(real_address, node).bits(),
        xcr(20).bits() - SOS_COURIER_FLOAT.bits() - fee.bits()
    );
    assert!(
        fs::read_to_string(&ana_pack)
            .unwrap()
            .starts_with(SOS_PACK_PREFIX)
    );
    let ben_pack = ben.file("from_sam.txt");
    // Said outright, it is taken as given, and nothing is asked of the vault.
    let out = sam.real(&[
        "sos-enrol",
        "--to",
        &ben.private_address(),
        "--name",
        "Ben",
        "--as",
        "Sam",
        "--tickets",
        "4",
        "--first-id",
        "3",
        "--duress-pin",
        PIN,
        "--out",
        &ben_pack,
    ]);
    assert!(out.contains("withdrawals #3 to #6"), "{out}");
    let status = sam.real(&["sos-status", "--duress-pin", PIN]);
    assert!(status.contains("on, 2 guardian(s)"), "{status}");
    assert!(status.contains("enough for 14 alarm(s)"), "{status}");
    assert!(status.contains("Ana") && status.contains("Ben"), "{status}");

    // --- The guardians take in their packs. Nobody else can. ---
    let out = ana.cli(&["sos-guard-add", "--code", &format!("@{ana_pack}")]);
    assert!(out.contains("Now guarding   : Sam"), "{out}");
    assert!(out.contains(&hex(vault)), "{out}");
    ben.cli(&["sos-guard-add", "--code", &format!("@{ben_pack}")]);
    let (ok, _, why) = run_cli(
        &mallory.wallet,
        node,
        None,
        &["sos-guard-add", "--code", &format!("@{ana_pack}")],
    );
    assert!(
        !ok && why.contains("isn't a guardian pack for this wallet"),
        "{why}"
    );
    assert!(ana.cli(&["sos-watch"]).contains("No SOS."));

    // --- A drill from the real wallet is heard, and cancels nothing. ---
    let out = sam.real(&["sos-drill", "--duress-pin", PIN]);
    assert!(
        out.contains("Drill sent     : Ana") && out.contains("Drill sent     : Ben"),
        "{out}"
    );
    let out = ana.cli(&["sos-watch"]);
    assert!(
        out.contains("SOS from Sam: drill") && out.contains("only a test"),
        "{out}"
    );

    // =========================================================================================
    // Under duress. The thief has Sam open the wallet (Sam types the duress PIN) and withdraw
    // 4 XCR from the vault to the thief's address. The twin does the same with no guardians.
    // =========================================================================================
    let kit_before = sam.kit_bytes();
    let courier_before = courier_balance(&sam.decoy_seed, node).unwrap().1;
    let sam_before = balance(vault, node);
    let twin_before = balance(twin.decoy_address(), node);
    let thief_before = balance(thief.address(), node);
    let withdraw = [
        "vault-withdraw",
        "--amount",
        "4",
        "--to",
        &hex(thief.address()),
    ];
    let sam_out = sam.duress(&withdraw);
    let twin_out = twin.duress(&withdraw);

    // It is really queued, on chain, to the thief, with the full cooling time ahead.
    assert!(
        sam_out.contains("Safety Vault Withdrawal Queued : true"),
        "{sam_out}"
    );
    let v = fetch_vault_state(node, &vault).unwrap();
    assert_eq!(v.balance, xcr(6));
    assert_eq!(v.pending.len(), 1);
    let (id, to, amount, unlock_at_ms) = v.pending[0];
    assert_eq!((id, to, amount), (2, thief.address(), xcr(4)));
    assert!(
        unlock_at_ms - v.now_ms > 86_000_000,
        "a day of cooling left"
    );

    // What the screen shows is what the twin's shows.
    assert_eq!(labels(&sam_out), labels(&twin_out));
    says_nothing_of_sos(&sam_out);
    let sam_status = sam.duress(&["vault-status"]);
    assert_eq!(labels(&sam_status), labels(&twin.duress(&["vault-status"])));
    assert!(
        sam_status.contains("Pending Withdrawals  : 1"),
        "{sam_status}"
    );
    let history_of = |o: &Owner| {
        o.duress(&["history"])
            .replace(&o.dir.display().to_string(), "")
    };
    let sam_history = history_of(&sam);
    // The same entries, apart from each transaction's own id.
    let kinds = |h: &str| -> Vec<String> {
        h.lines()
            .map(|l| l.split("ref=").next().unwrap_or("").to_owned())
            .collect()
    };
    assert_eq!(kinds(&sam_history), kinds(&history_of(&twin)));
    assert!(sam_history.contains("(1 entries)"), "{sam_history}");
    says_nothing_of_sos(&sam_history);
    // Asked outright, both answer alike; and the duress PIN can't open the setup.
    assert_eq!(sam.duress(&["sos-status"]), twin.duress(&["sos-status"]));
    assert_eq!(sam.duress(&["sos-status"]), sam.real(&["sos-status"]));
    let (ok, shown, refused) = sam.try_as(PIN, &["sos-status", "--duress-pin", PIN]);
    assert!(!ok && shown.is_empty());
    assert_eq!(
        refused,
        twin.try_as(PIN, &["sos-status", "--duress-pin", PIN]).2
    );
    assert_eq!(
        refused,
        twin.try_as(PASSWORD, &["sos-drill", "--duress-pin", "1111"])
            .2
    );

    // What the device holds is what the twin's holds: the same files, the kit the same size,
    // and Sam's kit not touched by sending.
    assert_eq!(sam.files(), twin.files());
    assert_eq!(sam.kit_bytes(), kit_before, "sending wrote nothing");
    assert_eq!(sam.kit_bytes().len(), SOS_KIT_FILE_LEN);
    assert_eq!(twin.kit_bytes().len(), SOS_KIT_FILE_LEN);
    for name in sam.files() {
        let lower = name.to_lowercase();
        assert!(
            !lower.contains("guard") && !lower.contains("alert"),
            "{name}"
        );
    }

    // What the chain shows of the decoy is what it shows of the twin: the withdrawal's fee and
    // nothing more. The two SOS payments were made by the courier.
    assert_eq!(
        twin_before.bits() - balance(twin.decoy_address(), node).bits(),
        fee.bits()
    );
    assert_eq!(sam_before.bits() - balance(vault, node).bits(), fee.bits());
    assert_eq!(
        courier_before.bits() - courier_balance(&sam.decoy_seed, node).unwrap().1.bits(),
        sos_cost(2).bits()
    );
    assert_eq!(
        sos_cost(1),
        SOS_CARRIER_AMOUNT.saturating_add(sos_carrier_fee())
    );

    // What anyone watching the network sees: two private payments of one chip with a note,
    // from an account that isn't the decoy, the same in every size as an ordinary one-chip
    // payment with a long note (sent here by a stranger to the thief).
    send_note(&mallory, &thief, &"x".repeat(80));
    let outputs = xcr_net::fetch_all_stealth_outputs(node, Duration::from_secs(8)).unwrap();
    let shapes: Vec<(Amount, usize, usize)> = outputs
        .iter()
        .map(|(_, amount, _, _, memo, kem)| (*amount, memo.len(), kem.len()))
        .collect();
    // Two drills, two SOS, one ordinary: all alike.
    assert_eq!(shapes.len(), 5, "{shapes:?}");
    assert!(
        shapes.iter().all(|s| *s == (SOS_CARRIER_AMOUNT, 80, 1_088)),
        "{shapes:?}"
    );

    // --- Ana's watch hears it and cancels the withdrawal, a day before it would unlock. ---
    let out = ana.cli(&["sos-watch"]);
    assert!(
        out.contains("SOS from Sam: forced Safety Vault withdrawal #2"),
        "{out}"
    );
    assert!(out.contains("cancelled; 4"), "{out}");
    let v = fetch_vault_state(node, &vault).unwrap();
    assert!(v.pending.is_empty(), "cancelled");
    assert_eq!(v.balance, xcr(10), "the money is back in the vault");
    assert_eq!(balance(thief.address(), node), thief_before);
    // The guardian paid nothing for it.
    let ana_seed = ana.seed();
    let ana_book = sos_guard_book_path(&ana.wallet);
    let alerts = guardian_book(&ana_book, &ana_seed).unwrap().alerts;
    assert_eq!(
        alerts.last().unwrap().state,
        AlertState::Cancelled { restored: xcr(4) }
    );
    // The twin, with no guardians, is still on its way to losing the money.
    assert_eq!(pending_ids(&twin.decoy_address(), node), [2]);

    // Ben is a little later. He claims the payment first, as his wallet does on any scan, and
    // still hears the SOS from his history; there is nothing left to cancel.
    let (_, claimed) =
        cli_scan_and_claim_stealth_v2(&WalletFile::new(&ben.wallet), node, true).unwrap();
    assert!(claimed.iter().filter(|m| m.2).count() >= 2, "{claimed:?}");
    let out = ben.cli(&["sos-watch"]);
    assert!(
        out.contains("forced Safety Vault withdrawal #2") && out.contains("nothing is queued"),
        "{out}"
    );
    // Running the watch again finds nothing new.
    assert!(ana.cli(&["sos-watch"]).contains("No SOS."));
    assert!(ben.cli(&["sos-watch"]).contains("No SOS."));

    // =========================================================================================
    // Negatives. The owner queues withdrawal #3 in peace; nothing below may cancel it.
    // =========================================================================================
    let resp =
        vault_queue_withdrawal_with_seed(&sam.decoy_seed, thief.address(), xcr(3), fee, node)
            .unwrap();
    assert!(
        matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "{resp:?}"
    );
    assert_eq!(pending_ids(&vault, node), [3]);
    assert!(
        ana.cli(&["sos-watch"]).contains("No SOS."),
        "no SOS was sent"
    );
    let ward_key = guardian_book(&ana_book, &ana_seed).unwrap().wards[0].key;
    let genuine = alerts.last().unwrap().message;

    // A stranger who knows Ana's address, the vault and the format, but not the shared secret.
    for id in [3, 0] {
        let forged = SosMessage::new(
            SosReason::VaultWithdrawal,
            &vault,
            id,
            now(),
            id.to_le_bytes(),
        );
        send_note(&mallory, &ana, &forged.to_memo(&[0xEE; 32]));
    }
    let out = ana.cli(&["sos-watch"]);
    assert!(out.contains("2 note(s) shaped like an SOS"), "{out}");
    assert!(out.contains("No SOS."), "{out}");
    assert_eq!(pending_ids(&vault, node), [3]);

    // The very SOS Ana acted on, sent to her again.
    send_note(&mallory, &ana, &genuine.to_memo(&ward_key));
    let out = ana.cli(&["sos-watch"]);
    assert!(out.contains("No SOS."), "{out}");
    // The forged notes are still on the network's list (nobody has claimed those payments),
    // but they were reported once and are not reported again.
    assert!(!out.contains("shaped like an SOS"), "{out}");
    assert_eq!(guardian_book(&ana_book, &ana_seed).unwrap().judged.len(), 2);
    assert_eq!(pending_ids(&vault, node), [3]);

    // A genuine SOS for #3 that is older than a guardian will act on.
    let stale = SosMessage::new(
        SosReason::VaultWithdrawal,
        &vault,
        3,
        now() - SOS_FRESHNESS_SECS - 60,
        [0x55; 8],
    );
    send_note(&mallory, &ana, &stale.to_memo(&ward_key));
    let out = ana.cli(&["sos-watch"]);
    assert!(out.contains("1 SOS dated too long ago"), "{out}");
    let again = ana.cli(&["sos-watch"]);
    assert!(
        again.contains("No SOS.") && !again.contains("Ignored"),
        "{again}"
    );
    assert_eq!(pending_ids(&vault, node), [3]);
    assert_eq!(
        guardian_book(&ana_book, &ana_seed).unwrap().alerts.len(),
        alerts.len(),
        "nothing refused was recorded"
    );

    // --- A second forced withdrawal: the guardian may hold the cancellation back a while. ---
    sam.duress(&[
        "vault-withdraw",
        "--amount",
        "2",
        "--to",
        &hex(thief.address()),
    ]);
    assert_eq!(pending_ids(&vault, node), [3, 4]);
    let out = ana.cli(&["sos-watch", "--delay-secs", "3600"]);
    assert!(out.contains("Waiting") && out.contains("#4"), "{out}");
    assert_eq!(pending_ids(&vault, node), [3, 4]);
    let out = ana.cli(&["sos-watch"]);
    assert!(out.contains("#4") && out.contains("cancelled; 2"), "{out}");
    // Only the withdrawal the SOS named: #3, made in peace, stands.
    assert_eq!(pending_ids(&vault, node), [3]);

    // --- A forced payment can't be taken back, but the guardians are told. ---
    let out = sam.duress(&[
        "pay",
        "--public",
        "--to",
        &thief.private_address(),
        "--amount",
        "1",
    ]);
    assert!(out.contains("Accepted          : true"), "{out}");
    says_nothing_of_sos(&out);
    let out = ana.cli(&["sos-watch"]);
    assert!(
        out.contains("SOS from Sam: forced payment") && out.contains("reach them another way"),
        "{out}"
    );
    assert_eq!(sam.kit_bytes(), kit_before, "still untouched");
    assert_eq!(
        sam.duress(&["history"]).lines().count(),
        3,
        "deposit and payment only"
    );

    // --- Every other way the wallet has of sending money raises it too. Each command is its own
    // run of the program, so each tells the guardians once. ---
    for (what, args) in [
        (
            "the day's free payment",
            vec!["pay-free", "--to", &hex(thief.address()), "--amount", "1"],
        ),
        (
            "a cancellable send",
            vec![
                "send-cancellable",
                "--to",
                &hex(thief.address()),
                "--amount",
                "1",
            ],
        ),
        (
            "a batch of payments",
            vec![
                "pay-multi",
                "--batch",
                &format!("{0}:0.5,{0}:0.5", thief.private_address()),
            ],
        ),
    ] {
        let known = guardian_book(&ana_book, &ana_seed).unwrap().alerts.len();
        let out = sam.duress(&args);
        says_nothing_of_sos(&out);
        let heard = ana.cli(&["sos-watch"]);
        assert!(
            heard.contains("SOS from Sam: forced payment"),
            "{what}: {heard}\n{out}"
        );
        // One alarm for the command, however many payments it made.
        assert_eq!(
            guardian_book(&ana_book, &ana_seed).unwrap().alerts.len(),
            known + 1,
            "{what}"
        );
    }
    assert_eq!(sam.kit_bytes(), kit_before);

    // --- With no courier to pay, the decoy pays for its own SOS: seen in its balance, but sent. ---
    let enrolled = enrol_guardian(
        &sos_kit_path(&twin.wallet),
        &twin.decoy_seed,
        &xcr_sdk::stealth_keypair(&ana_seed).meta_address(),
        "Ana",
        "Twin",
        3,
        1,
        now(),
    )
    .unwrap();
    add_ward(&ana_book, &ana_seed, &enrolled.pack_code, None, now()).unwrap();
    assert_eq!(
        courier_balance(&twin.decoy_seed, node).unwrap().1,
        Amount::ZERO
    );
    let twin_vault = twin.decoy_address();
    let twin_before = balance(twin_vault, node);
    twin.duress(&[
        "vault-withdraw",
        "--amount",
        "1",
        "--to",
        &hex(thief.address()),
    ]);
    assert_eq!(
        twin_before.bits() - balance(twin_vault, node).bits(),
        fee.bits() + sos_cost(1).bits()
    );
    assert_eq!(pending_ids(&twin_vault, node), [2, 3]);
    let out = ana.cli(&["sos-watch"]);
    assert!(
        out.contains("SOS from Twin") && out.contains("cancelled; 1"),
        "{out}"
    );
    // Withdrawal #2 was queued before Ana guarded this vault: she holds nothing that cancels it.
    assert_eq!(pending_ids(&twin_vault, node), [2]);

    // --- The real wallet does all this without a word to anyone. ---
    let listed = ana.cli(&["sos-guard-list"]);
    let alerts_before = listed.matches("Alert").count();
    sam.real(&[
        "pay",
        "--public",
        "--to",
        &thief.private_address(),
        "--amount",
        "1",
    ]);
    assert!(ana.cli(&["sos-watch"]).contains("No SOS."));
    assert_eq!(
        ana.cli(&["sos-guard-list"]).matches("Alert").count(),
        alerts_before
    );

    // --- What is left in the courier goes back to the real wallet, on the owner's say alone. ---
    let (ok, _, refused) = sam.try_as(PIN, &["sos-sweep", "--duress-pin", PIN]);
    assert!(
        !ok && refused.contains("don't open a wallet and its decoy"),
        "{refused}"
    );
    let held = courier_balance(&sam.decoy_seed, node).unwrap().1;
    assert!(held > sos_cost(2), "{held:?}");
    let real_before = balance(real_address, node);
    let out = sam.real(&["sos-sweep", "--duress-pin", PIN]);
    assert!(out.contains("Returned"), "{out}");
    assert_eq!(
        courier_balance(&sam.decoy_seed, node).unwrap().1,
        Amount::ZERO
    );
    assert_eq!(
        balance(real_address, node).bits() - real_before.bits(),
        held.bits() - 2 * fee.bits()
    );
    let (ok, _, why) = sam.try_as(PASSWORD, &["sos-sweep", "--duress-pin", PIN]);
    assert!(!ok && why.contains("nothing worth moving"), "{why}");
    let status = sam.real(&["sos-status", "--duress-pin", PIN]);
    assert!(
        status.contains("enough for 0 alarm(s)") && status.contains("sos-fund"),
        "{status}"
    );

    // =========================================================================================
    // With the new-recipient shield switched on in the decoy, and a co-pilot named. The shield
    // refuses any payment of its amount or more to a private address, which is just what an
    // SOS is; and the courier is empty now, so the decoy itself has to pay for the SOS.
    // =========================================================================================
    let carol = Device::new(&dir, "carol", node);
    let dora = Device::new(&dir, "dora", node);
    let erin = Device::new(&dir, "erin", node);
    let out = sam.duress(&["shield-set", "--amount", "0.01"]);
    assert!(out.contains("in force now"), "{out}");
    assert_eq!(
        courier_balance(&sam.decoy_seed, node).unwrap().1,
        Amount::ZERO
    );
    let shield_book = || {
        load_book(
            &cli_co_pilot_path_for(&sam.wallet, &sam.decoy_seed),
            &sam.decoy_seed,
        )
        .unwrap()
    };
    let alerts = || guardian_book(&ana_book, &ana_seed).unwrap().alerts.len();
    let guardians = xcr_cli::silent_sos::kit(&sos_kit_path(&sam.wallet), &sam.decoy_seed)
        .guardians
        .len();
    assert!(guardians >= 1);

    // A payment like the SOS carrier, chosen by whoever holds the wallet, is stopped. Nothing
    // left the wallet, so nobody is told.
    let (ok, _, why) = sam.try_as(
        PIN,
        &[
            "pay",
            "--public",
            "--to",
            &ana.private_address(),
            "--amount",
            "0.01",
        ],
    );
    assert!(!ok && why.contains("new-recipient shield"), "{why}");
    assert!(ana.cli(&["sos-watch"]).contains("No SOS."));

    // Forced to pay a stranger: the shield makes it a cancellable send. The guardians hear of
    // it: the SOS went past the shield, paid by the decoy.
    let known = alerts();
    let decoy_before = balance(sam.decoy_address(), node);
    let out = sam.duress(&[
        "pay",
        "--public",
        "--to",
        &hex(dora.address()),
        "--amount",
        "1",
    ]);
    says_nothing_of_sos(&out);
    assert_eq!(shield_book().shielded.len(), 1, "{out}");
    let spent = decoy_before.bits() - balance(sam.decoy_address(), node).bits();
    assert!(
        spent >= xcr(1).bits() + sos_cost(guardians).bits(),
        "the decoy paid for its SOS: {spent}"
    );
    let heard = ana.cli(&["sos-watch"]);
    assert!(heard.contains("SOS from Sam: forced payment"), "{heard}");
    assert_eq!(alerts(), known + 1);

    // A co-pilot is named afterwards, and is owed the two notes about that send. The wallet
    // sends them when it next looks for its co-pilot's answer: a run of the program that makes
    // two small private payments and nothing else. Those are not payments anyone was made to
    // send, and no guardian hears of them.
    assert_eq!(shield_book().shielded[0].note_parts_sent, 0);
    let out = sam.duress(&[
        "copilot-set",
        "--to",
        &carol.private_address(),
        "--name",
        "Carol",
    ]);
    assert!(out.contains("in force now"), "{out}");
    sam.duress(&["copilot-check"]);
    assert_eq!(
        shield_book().shielded[0].note_parts_sent,
        2,
        "the co-pilot's notes went out"
    );
    assert!(ana.cli(&["sos-watch"]).contains("No SOS."));
    assert_eq!(alerts(), known + 1);

    // Forced again, with the co-pilot in place: the notes and the SOS leave the same pocket in
    // the same run. The guardians hear of it once, and the co-pilot gets its notes (one may
    // have had to wait for the next look).
    let out = sam.duress(&[
        "pay",
        "--public",
        "--to",
        &hex(erin.address()),
        "--amount",
        "1",
    ]);
    says_nothing_of_sos(&out);
    let heard = ana.cli(&["sos-watch"]);
    assert!(heard.contains("SOS from Sam: forced payment"), "{heard}");
    assert_eq!(alerts(), known + 2);
    for _ in 0..5 {
        if shield_book()
            .shielded
            .iter()
            .all(|s| s.note_parts_sent == 2)
        {
            break;
        }
        sam.duress(&["copilot-check"]);
    }
    assert_eq!(shield_book().shielded.len(), 2);
    assert!(
        shield_book()
            .shielded
            .iter()
            .all(|s| s.note_parts_sent == 2)
    );
    assert!(ana.cli(&["sos-watch"]).contains("No SOS."));
    assert_eq!(alerts(), known + 2);

    // The decoy's shield has not come to know the guardian it told.
    let ana_key = xcr_sdk::address_check::canonical_address(&ana.private_address());
    let known_to_shield = shield_book().known();
    assert!(
        known_to_shield.iter().all(|k| k.address != ana_key),
        "the shield's book doesn't hold a guardian"
    );
    assert!(
        !known_to_shield.is_empty(),
        "it does hold whom the decoy paid"
    );

    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
