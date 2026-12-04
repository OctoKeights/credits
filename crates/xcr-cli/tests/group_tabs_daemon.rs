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

//! Group tabs end to end: three wallets share a tab by passing codes through the real `xcr-cli`
//! binary, then settle on a real daemon process. Checks that each payer's settlement moves
//! exactly what the tab says on chain, that it can't be paid twice (neither by asking again nor
//! after losing the local record), and that a payment the node refuses leaves nothing behind.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::group_tabs::{
    SettleOutcome, group_tab_book_path, settle_tab, settlement_fee, view_tab,
};
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon, load_wallet_seed, save_wallet_seed};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::group_tabs::{GROUP_EXPENSE_PREFIX, GROUP_INVITE_PREFIX, GROUP_SIGNATURE_PREFIX};
use xcr_types::{Address, Amount};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_GROUP_TABS_DAEMON_DATADIR";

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
        .arg("group_tab_settles_on_a_real_daemon")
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

fn bits(a: Amount) -> i128 {
    i128::from(a.bits())
}

/// One member's device: a wallet file, driven through the `xcr-cli` binary.
struct Device {
    wallet: PathBuf,
    dir: PathBuf,
    node: SocketAddr,
}

impl Device {
    fn seed(&self) -> [u8; 32] {
        load_wallet_seed(&self.wallet).unwrap()
    }

    fn address(&self) -> Address {
        xcr_sdk::pocket_keypair(&self.seed()).address()
    }

    fn book(&self) -> PathBuf {
        group_tab_book_path(&self.wallet)
    }

    /// Runs `xcr-cli <args> --wallet <this wallet> --node <node>` and returns
    /// `(succeeded, stdout, stderr)`.
    fn try_cli(&self, args: &[&str]) -> (bool, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_xcr-cli"))
            .args(args)
            .arg("--devnet")
            .arg("--wallet")
            .arg(&self.wallet)
            .arg("--node")
            .arg(self.node.to_string())
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn cli(&self, args: &[&str]) -> String {
        let (ok, stdout, stderr) = self.try_cli(args);
        assert!(ok, "xcr-cli {args:?} failed: {stderr}\n{stdout}");
        stdout
    }

    /// A path in this device's folder, as text.
    fn file(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    /// Runs a command that writes codes to `--out`, and returns the `@file` to pass on.
    fn cli_out(&self, args: &[&str], name: &str) -> String {
        let path = self.file(name);
        let mut all = args.to_vec();
        all.extend_from_slice(&["--out", &path]);
        self.cli(&all);
        assert!(Path::new(&path).exists(), "{args:?} wrote nothing");
        format!("@{path}")
    }

    fn net(&self, group: &str) -> i128 {
        view_tab(&self.book(), &self.seed(), group)
            .unwrap()
            .my_balance()
    }
}

fn read(at_file: &str) -> String {
    fs::read_to_string(at_file.trim_start_matches('@')).unwrap()
}

#[test]
fn group_tab_settles_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_group_tabs_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    let fee = settlement_fee();

    let device = |name: &str, on_chain: bool| -> Device {
        let home = dir.join(name);
        fs::create_dir_all(&home).unwrap();
        let wallet = home.join("credit.wallet");
        let seed = xcr_sdk::new_master_seed();
        if on_chain {
            cli_init_wallet(&WalletFile::new(&wallet), seed, node).unwrap();
        } else {
            save_wallet_seed(&WalletFile::new(&wallet), &seed).unwrap();
        }
        Device {
            wallet,
            dir: home,
            node,
        }
    };
    let alice = device("alice", true);
    let bob = device("bob", true);
    let carol = device("carol", true);
    // Dave has a wallet but has never appeared on chain.
    let dave = device("dave", false);
    let start = xcr(20);
    for d in [&alice, &bob, &carol] {
        assert_eq!(balance(d.address(), node), start);
    }

    // --- Alice starts the group; Bob and Carol join by passing invitation codes. ---
    let invite = alice.cli_out(
        &["group-tab-create", "--name", "Lisbon", "--as", "Alice"],
        "invite.txt",
    );
    assert!(read(&invite).starts_with(GROUP_INVITE_PREFIX));
    let from_bob = bob.cli_out(
        &["group-tab-join", "--code", &invite, "--as", "Bob"],
        "invite.txt",
    );
    let from_carol = carol.cli_out(
        &["group-tab-join", "--code", &from_bob, "--as", "Carol"],
        "invite.txt",
    );
    // The invitation is short enough to pass on the command line itself.
    let roster = read(&from_carol);
    let seen = alice.cli(&["group-tab-import", "--code", roster.trim()]);
    assert!(seen.contains("2 new member(s)"), "{seen}");
    bob.cli(&["group-tab-import", "--code", &from_carol]);
    let listed = alice.cli(&["group-tab-list"]);
    assert!(listed.contains("Lisbon (3 members)"), "{listed}");

    // --- Alice pays 9 XCR for dinner, split three ways; it counts once both have signed. ---
    let dinner = alice.cli_out(
        &["group-tab-add", "--amount", "9", "--memo", "dinner"],
        "dinner.txt",
    );
    assert!(read(&dinner).starts_with(GROUP_EXPENSE_PREFIX));
    assert_eq!(
        alice.net("Lisbon"),
        0,
        "nobody has agreed to owe anything yet"
    );
    let bob_sig = bob.cli_out(&["group-tab-sign", "--code", &dinner], "dinner_sig.txt");
    assert!(read(&bob_sig).starts_with(GROUP_SIGNATURE_PREFIX));
    let carol_sig = carol.cli_out(&["group-tab-sign", "--code", &dinner], "dinner_sig.txt");
    alice.cli(&["group-tab-import", "--code", &bob_sig]);
    let done = alice.cli(&["group-tab-import", "--code", &carol_sig]);
    assert!(done.contains("(complete)"), "{done}");
    assert_eq!(alice.net("Lisbon"), bits(xcr(6)));

    // --- Bob pays 3 XCR for a taxi: 1 for himself, 2 for Carol. ---
    let taxi = bob.cli_out(
        &[
            "group-tab-add",
            "--group",
            "lisbon",
            "--amount",
            "3",
            "--split",
            "Bob:1,Carol:2",
            "--memo",
            "taxi",
        ],
        "taxi.txt",
    );
    let taxi_sig = carol.cli_out(&["group-tab-sign", "--code", &taxi], "taxi_sig.txt");
    bob.cli(&["group-tab-import", "--code", &taxi_sig]);
    // An entry whose shares don't add up is refused.
    let (ok, _, why) = bob.try_cli(&["group-tab-add", "--amount", "3", "--split", "Carol:2"]);
    assert!(!ok && why.contains("don't add up"), "{why}");

    // --- Everyone exports what they have and imports the others': one ledger everywhere. ---
    let sync = |devices: &[&Device]| {
        let exports: Vec<String> = devices
            .iter()
            .map(|d| d.cli_out(&["group-tab-export", "--group", "Lisbon"], "export.txt"))
            .collect();
        for d in devices {
            for export in &exports {
                d.cli(&["group-tab-import", "--code", export]);
            }
        }
    };
    sync(&[&alice, &bob, &carol]);
    let view = view_tab(&alice.book(), &alice.seed(), "Lisbon").unwrap();
    for d in [&bob, &carol] {
        let theirs = view_tab(&d.book(), &d.seed(), "Lisbon").unwrap();
        assert_eq!(theirs.balances, view.balances);
        assert_eq!(theirs.plan, view.plan);
    }
    assert_eq!(view.entries, 2);
    assert_eq!(view.balances.iter().map(|b| b.net_bits).sum::<i128>(), 0);
    assert_eq!(alice.net("Lisbon"), bits(xcr(6)));
    assert_eq!(bob.net("Lisbon"), -bits(xcr(1)));
    assert_eq!(carol.net("Lisbon"), -bits(xcr(5)));
    assert_eq!(view.plan.transfers.len(), 2);
    let shown = carol.cli(&["group-tab-balances"]);
    assert!(shown.contains("Carol pays Alice"), "{shown}");
    assert!(shown.contains("Bob pays Alice"), "{shown}");
    // Nothing has touched the chain so far.
    for d in [&alice, &bob, &carol] {
        assert_eq!(balance(d.address(), node), start);
    }

    // --- Carol settles: one Bundle pays Alice the 5 XCR she owes. ---
    let paid = carol.cli_out(&["group-tab-settle"], "paid.txt");
    assert_eq!(
        balance(carol.address(), node),
        start.checked_sub(xcr(5)).unwrap().checked_sub(fee).unwrap()
    );
    assert_eq!(
        balance(alice.address(), node),
        start.checked_add(xcr(5)).unwrap()
    );
    // Until Alice confirms, Carol's tab still shows the debt, but asking again pays nothing.
    assert_eq!(carol.net("Lisbon"), -bits(xcr(5)));
    let again = carol.cli(&["group-tab-settle"]);
    assert!(again.contains("Already paid"), "{again}");
    assert!(matches!(
        settle_tab(&carol.book(), &carol.seed(), "Lisbon", node, now()).unwrap(),
        SettleOutcome::AwaitingConfirmation(ref waiting) if waiting.len() == 1
    ));
    assert_eq!(
        balance(alice.address(), node),
        start.checked_add(xcr(5)).unwrap(),
        "not paid twice"
    );
    // Alice confirms; the debt is gone on both devices.
    let confirmed = alice.cli_out(&["group-tab-sign", "--code", &paid], "carol_paid_sig.txt");
    carol.cli(&["group-tab-import", "--code", &confirmed]);
    assert_eq!(carol.net("Lisbon"), 0);
    assert_eq!(alice.net("Lisbon"), bits(xcr(1)));
    assert!(matches!(
        settle_tab(&carol.book(), &carol.seed(), "Lisbon", node, now()).unwrap(),
        SettleOutcome::NothingOwed
    ));

    // --- Bob settles, then loses his record of it (an old backup of his tabs). ---
    sync(&[&alice, &bob, &carol]);
    assert_eq!(bob.net("Lisbon"), -bits(xcr(1)));
    let backup = fs::read(bob.book()).unwrap();
    let first = match settle_tab(&bob.book(), &bob.seed(), "Lisbon", node, now()).unwrap() {
        SettleOutcome::Paid(bundles) => bundles,
        other => panic!("{other:?}"),
    };
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].transfers.len(), 1);
    assert_eq!(first[0].transfers[0].to, alice.address());
    assert_eq!(first[0].debited, xcr(1).checked_add(fee).unwrap());
    let after_bob = start.checked_sub(xcr(1)).unwrap().checked_sub(fee).unwrap();
    assert_eq!(balance(bob.address(), node), after_bob);
    let alice_has = start.checked_add(xcr(6)).unwrap();
    assert_eq!(balance(alice.address(), node), alice_has);
    // Settling the same ledger again signs the same Bundle, which is found on chain: the
    // payment is recorded again and no money moves.
    fs::write(bob.book(), &backup).unwrap();
    let second = match settle_tab(&bob.book(), &bob.seed(), "Lisbon", node, now()).unwrap() {
        SettleOutcome::Paid(bundles) => bundles,
        other => panic!("{other:?}"),
    };
    assert_eq!(second[0].bundle_id, first[0].bundle_id);
    assert_eq!(balance(bob.address(), node), after_bob, "not paid twice");
    assert_eq!(balance(alice.address(), node), alice_has);
    // Alice confirms Bob's payment, everyone syncs, and the tab is settled.
    let record = bob.file("paid.txt");
    fs::write(&record, second[0].records[0].to_code()).unwrap();
    let confirmed = alice.cli_out(
        &["group-tab-sign", "--code", &format!("@{record}")],
        "bob_paid_sig.txt",
    );
    bob.cli(&["group-tab-import", "--code", &confirmed]);
    sync(&[&alice, &bob, &carol]);
    for d in [&alice, &bob, &carol] {
        let view = view_tab(&d.book(), &d.seed(), "Lisbon").unwrap();
        assert_eq!(view.entries, 4);
        assert!(view.balances.iter().all(|b| b.net_bits == 0), "{view:?}");
        assert!(view.plan.transfers.is_empty());
        assert!(view.pending.is_empty());
    }
    let settled = alice.cli(&["group-tab-balances", "--group", "Lisbon"]);
    assert!(settled.contains("nobody owes anything"), "{settled}");

    // --- A payment the node refuses leaves no record behind. ---
    // Alice owes Dave, whose pocket doesn't exist on chain, so the Bundle can't pay him.
    let flat = dave.cli_out(
        &["group-tab-create", "--name", "Flat", "--as", "Dave"],
        "flat.txt",
    );
    let back = alice.cli_out(
        &["group-tab-join", "--code", &flat, "--as", "Alice"],
        "flat.txt",
    );
    dave.cli(&["group-tab-import", "--code", &back]);
    let rent = dave.cli_out(&["group-tab-add", "--amount", "2"], "rent.txt");
    let rent_sig = alice.cli_out(&["group-tab-sign", "--code", &rent], "rent_sig.txt");
    dave.cli(&["group-tab-import", "--code", &rent_sig]);
    assert_eq!(alice.net("Flat"), -bits(xcr(1)));
    let (ok, _, why) = alice.try_cli(&["group-tab-settle", "--group", "Flat"]);
    assert!(!ok && why.contains("refused the payment"), "{why}");
    assert_eq!(balance(alice.address(), node), alice_has, "nothing left");
    let view = view_tab(&alice.book(), &alice.seed(), "Flat").unwrap();
    assert!(view.pending.is_empty(), "no record of a payment never made");
    assert_eq!(view.my_balance(), -bits(xcr(1)));
    // With two groups on the device, a command has to say which.
    let (ok, _, why) = alice.try_cli(&["group-tab-balances"]);
    assert!(!ok && why.contains("More than one group"), "{why}");

    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
