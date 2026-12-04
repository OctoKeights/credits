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

//! Milestone pledges end to end: a real daemon process (a local devnet) driven through the
//! `xcr-cli` binary.
//!
//! A creator opens a pledge released in three tranches. Two backers fund it, and the first
//! tranche reaches the beneficiary at that seal with nobody asking. One backer vetoes, thinks
//! again and withdraws; then the backer holding more than half vetoes, and everything not yet
//! released goes back to both backers in proportion to what each pledged. The balances are
//! exact to the bit, and all of it is still so after the daemon restarts. A second pledge,
//! which nobody vetoes, pays its later tranche by itself when its time comes, after the
//! restart.
//!
//! Creating, joining and vetoing are contract operations, so each is confirmed at the next
//! seal; the releases and refunds are paid by the seal itself.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use xcr_cli::WalletFile;
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_types::{Address, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_MILESTONE_PLEDGES_DAEMON_DATADIR";
const FEE: u64 = MIN_BASE_FEE_BITS;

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
        .arg("a_majority_veto_refunds_what_a_milestone_pledge_has_not_released")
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

fn balance(addr: Address, node: SocketAddr) -> u64 {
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
        } => balance.bits(),
        other => panic!("unexpected {other:?}"),
    }
}

/// Waits, for at most `secs` seconds, until `addr` holds exactly `want`. A release or a refund
/// is paid by a seal, so it may land a moment after an operation's own receipt, or only when
/// its time has come.
fn wait_for_balance(addr: Address, node: SocketAddr, want: u64, secs: u64, what: &str) {
    let start = Instant::now();
    loop {
        let have = balance(addr, node);
        if have == want {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(secs),
            "{what}: balance is {have}, expected {want}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn hex(a: &Address) -> String {
    format!("xcr1_{}", xcr_sdk::hex_encode(a.as_bytes()))
}

/// Runs `xcr-cli <args> --wallet <wallet> --node <node>` and returns `(succeeded, stdout, stderr)`.
fn try_cli(wallet: &Path, node: SocketAddr, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_xcr-cli"))
        .args(args)
        .arg("--devnet")
        .arg("--wallet")
        .arg(wallet)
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

fn cli(wallet: &Path, node: SocketAddr, args: &[&str]) -> String {
    let (ok, stdout, stderr) = try_cli(wallet, node, args);
    assert!(ok, "xcr-cli {args:?} failed: {stderr}\n{stdout}");
    stdout
}

/// What `xcr-cli <args>` says when it must fail.
fn cli_refused(wallet: &Path, node: SocketAddr, args: &[&str]) -> String {
    let (ok, stdout, stderr) = try_cli(wallet, node, args);
    assert!(!ok, "xcr-cli {args:?} must fail, but said:\n{stdout}");
    stderr
}

/// The text after `label` on the line of `stdout` that starts with it.
fn field(stdout: &str, label: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` in:\n{stdout}"))
        .trim()
        .to_owned()
}

#[test]
fn a_majority_veto_refunds_what_a_milestone_pledge_has_not_released() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!(
        "xcr_milestone_pledges_daemon_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;

    // The binary only opens wallets whose seed carries the current version mark.
    let wallet = |name: &str| {
        let path = dir.join(format!("{name}.wallet"));
        let (address, _) =
            cli_init_wallet(&WalletFile::new(&path), xcr_sdk::new_master_seed(), node).unwrap();
        (path, address)
    };
    let (creator_w, creator) = wallet("creator");
    let (ben_w, ben) = wallet("beneficiary");
    let (alice_w, alice) = wallet("alice");
    let (bob_w, bob) = wallet("bob");
    let bits = |xcr: &str| xcr_sdk::parse_decimal_xcr(xcr).unwrap().bits();
    let (c0, n0, a0, b0) = (
        balance(creator, node),
        balance(ben, node),
        balance(alice, node),
        balance(bob, node),
    );
    assert!(
        a0 > bits("5") && b0 > bits("5"),
        "the test's amounts assume funded wallets"
    );

    // ------------------------------------------------------------------------------------
    // 1. A schedule that breaks the rules is explained before anything is sent.
    // ------------------------------------------------------------------------------------
    let ben_hex = hex(&ben);
    let create_args = |tranches: &[&str]| -> Vec<String> {
        let mut args: Vec<String> = [
            "milestone-pledge-create",
            "--to",
            &ben_hex,
            "--label",
            "Bridge repair",
            "--amount",
            "6",
            "--timelock-secs",
            "600",
        ]
        .iter()
        .map(|a| (*a).to_owned())
        .collect();
        for t in tranches {
            args.push("--tranche".to_owned());
            args.push((*t).to_owned());
        }
        args
    };
    let run_create = |tranches: &[&str], must_work: bool| -> String {
        let owned = create_args(tranches);
        let args: Vec<&str> = owned.iter().map(String::as_str).collect();
        if must_work {
            cli(&creator_w, node, &args)
        } else {
            cli_refused(&creator_w, node, &args)
        }
    };
    let err = run_create(&["2500@funded", "3500@+5s", "3000@+10s"], false);
    assert!(err.contains("exactly 10000"), "{err}");
    let err = run_create(&["10000@funded"], false);
    assert!(err.contains("2 to 4 tranches"), "{err}");

    // ------------------------------------------------------------------------------------
    // 2. The creator opens the pledge: 25% at funding, 35% and 40% shortly after the deadline.
    //    Opening it costs the creator the minimum fee and moves nothing else.
    // ------------------------------------------------------------------------------------
    let out = run_create(&["2500@funded", "3500@+5s", "4000@+10s"], true);
    assert!(out.contains("GroupPledge Open  : true"), "{out}");
    assert!(out.contains("Nobody has to close it"), "{out}");
    let id = field(&out, "GroupPledge ID    : ");
    assert_eq!(id.len(), 64, "{out}");
    assert_eq!(balance(creator, node), c0 - FEE);
    let show = |wallet: &Path, node: SocketAddr| {
        cli(
            wallet,
            node,
            &["milestone-pledge-show", "--group-pledge-id", &id],
        )
    };
    let out = show(&alice_w, node);
    assert_eq!(field(&out, "Status            : "), "Open");
    assert!(out.contains("Tranche 1         : 25.00%"), "{out}");
    assert!(out.contains("Tranche 3         : 40.00%"), "{out}");

    // ------------------------------------------------------------------------------------
    // 3. Alice pledges 2 XCR and Bob 4: the goal of 6 is met, and the first tranche, 1.5 XCR,
    //    reaches the beneficiary at that seal. The other 4.5 stay held.
    // ------------------------------------------------------------------------------------
    let join = |wallet: &Path, amount: &str| {
        cli(
            wallet,
            node,
            &[
                "group-pledge-join",
                "--group-pledge-id",
                &id,
                "--amount",
                amount,
            ],
        )
    };
    let out = join(&alice_w, "2");
    assert!(out.contains("Pledge Accepted: true"), "{out}");
    assert_eq!(balance(alice, node), a0 - bits("2") - FEE);
    assert_eq!(balance(ben, node), n0);
    // A veto before the pledge is funded is refused.
    let out = cli(
        &alice_w,
        node,
        &["milestone-pledge-veto", "--group-pledge-id", &id],
    );
    assert!(out.contains("Veto Recorded     : false"), "{out}");
    assert!(out.contains("not funded yet"), "{out}");
    let out = join(&bob_w, "4");
    assert!(out.contains("Pledge Accepted: true"), "{out}");
    assert!(out.contains("funded"), "{out}");
    wait_for_balance(ben, node, n0 + bits("1.5"), 30, "the first tranche");
    assert_eq!(balance(bob, node), b0 - bits("4") - FEE);

    let out = show(&alice_w, node);
    assert!(
        field(&out, "Status            : ").starts_with("Funded"),
        "{out}"
    );
    assert!(out.contains("[released]"), "{out}");
    assert_eq!(out.matches("[not released]").count(), 2, "{out}");
    assert!(
        field(&out, "A Veto Would Refund: ")
            .starts_with(&xcr_types::Amount::from_bits(bits("4.5")).format_symbolic()),
        "{out}"
    );
    assert_eq!(
        field(&out, "Your Veto Refund  : "),
        xcr_types::Amount::from_bits(bits("1.5")).format_symbolic()
    );
    // A funded pledge takes no more money, and nobody can close it by hand.
    let out = join(&alice_w, "1");
    assert!(out.contains("Pledge Accepted: false"), "{out}");
    let out = cli(
        &bob_w,
        node,
        &["group-pledge-finalize", "--group-pledge-id", &id],
    );
    assert!(out.contains("GroupPledge Closed: false"), "{out}");
    assert!(out.contains("settles by itself"), "{out}");

    // A second pledge, with a deadline 40 seconds away and its second half due 2 seconds
    // after that. Alice and Bob fund it with 1 XCR each; its first half is paid at once.
    let out = cli(
        &creator_w,
        node,
        &[
            "milestone-pledge-create",
            "--to",
            &ben_hex,
            "--label",
            "Bridge paint",
            "--amount",
            "2",
            "--timelock-secs",
            "40",
            "--tranche",
            "5000@funded",
            "--tranche",
            "5000@+2s",
        ],
    );
    let second_id = field(&out, "GroupPledge ID    : ");
    for wallet in [&alice_w, &bob_w] {
        let out = cli(
            wallet,
            node,
            &[
                "group-pledge-join",
                "--group-pledge-id",
                &second_id,
                "--amount",
                "1",
            ],
        );
        assert!(out.contains("Pledge Accepted: true"), "{out}");
    }
    wait_for_balance(
        ben,
        node,
        n0 + bits("2.5"),
        30,
        "the second pledge's first half",
    );
    // From here on the balances are counted from after the second pledge's joins.
    let (a0, b0, n0) = (a0 - bits("1") - FEE, b0 - bits("1") - FEE, n0 + bits("1"));

    // ------------------------------------------------------------------------------------
    // 4. Vetoes. Someone who backed nothing is refused. Alice's 2 of 6 is not more than half:
    //    it is recorded and nothing moves. She withdraws it again.
    // ------------------------------------------------------------------------------------
    let veto = |wallet: &Path, node: SocketAddr, command: &str| {
        cli(wallet, node, &[command, "--group-pledge-id", &id])
    };
    let out = veto(&creator_w, node, "milestone-pledge-veto");
    assert!(out.contains("Veto Recorded     : false"), "{out}");
    assert!(out.contains("only a backer"), "{out}");
    let out = veto(&alice_w, node, "milestone-pledge-veto");
    assert!(out.contains("Veto Recorded     : true"), "{out}");
    assert!(out.contains("more than half stops it"), "{out}");
    assert_eq!(balance(alice, node), a0 - bits("2") - 2 * FEE);
    let out = show(&alice_w, node);
    assert_eq!(field(&out, "Your Veto         : "), "yes");
    assert!(
        field(&out, "Status            : ").starts_with("Funded"),
        "{out}"
    );
    let out = veto(&alice_w, node, "milestone-pledge-veto");
    assert!(out.contains("Veto Recorded     : false"), "{out}");
    assert!(out.contains("already vetoed"), "{out}");
    let out = veto(&alice_w, node, "milestone-pledge-unveto");
    assert!(out.contains("Veto Withdrawn    : true"), "{out}");
    assert_eq!(balance(alice, node), a0 - bits("2") - 3 * FEE);
    assert_eq!(balance(ben, node), n0 + bits("1.5"));

    // ------------------------------------------------------------------------------------
    // 5. Bob holds 4 of 6, more than half: his veto passes. The 4.5 XCR not yet released go
    //    back pro rata, 1.5 to Alice and 3 to Bob. The beneficiary keeps the first tranche.
    // ------------------------------------------------------------------------------------
    let out = veto(&bob_w, node, "milestone-pledge-veto");
    assert!(out.contains("Veto Recorded     : true"), "{out}");
    assert!(out.contains("veto passed"), "{out}");
    let alice_end = a0 - bits("2") - 3 * FEE + bits("1.5");
    let bob_end = b0 - bits("4") - 2 * FEE + bits("3");
    wait_for_balance(alice, node, alice_end, 30, "Alice's refund");
    wait_for_balance(bob, node, bob_end, 30, "Bob's refund");
    assert_eq!(balance(ben, node), n0 + bits("1.5"));
    // The creator paid the fee for each of the two pledges it opened.
    assert_eq!(balance(creator, node), c0 - 2 * FEE);
    // Not one bit was made or lost: the three balances moved by exactly the fees.
    assert_eq!(
        balance(alice, node) + balance(bob, node) + balance(ben, node),
        a0 + b0 + n0 - 5 * FEE
    );
    let out = show(&bob_w, node);
    assert!(
        field(&out, "Status            : ").starts_with("Vetoed"),
        "{out}"
    );
    // The veto stands: it can be neither withdrawn nor cast again.
    let out = veto(&bob_w, node, "milestone-pledge-unveto");
    assert!(out.contains("Veto Withdrawn    : false"), "{out}");
    assert!(out.contains("has ended"), "{out}");

    // ------------------------------------------------------------------------------------
    // 6. A restart: the balances are the same, the pledge is still vetoed, and nothing more
    //    is ever released.
    // ------------------------------------------------------------------------------------
    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    assert_eq!(balance(alice, node), alice_end);
    assert_eq!(balance(bob, node), bob_end);
    assert_eq!(balance(ben, node), n0 + bits("1.5"));
    let out = show(&ben_w, node);
    assert!(
        field(&out, "Status            : ").starts_with("Vetoed"),
        "{out}"
    );
    assert!(out.contains("[released]"), "{out}");
    assert_eq!(out.matches("[not released]").count(), 2, "{out}");
    let out = veto(&alice_w, node, "milestone-pledge-veto");
    assert!(out.contains("Veto Recorded     : false"), "{out}");
    assert!(out.contains("has ended"), "{out}");

    // ------------------------------------------------------------------------------------
    // 7. The second pledge's later half falls due after its deadline. The restarted daemon
    //    pays it at the first seal from that time on, with nobody asking. The vetoed pledge
    //    releases nothing more.
    // ------------------------------------------------------------------------------------
    wait_for_balance(
        ben,
        node,
        n0 + bits("1.5") + bits("1"),
        120,
        "the second pledge's later half",
    );
    let out = cli(
        &ben_w,
        node,
        &["milestone-pledge-show", "--group-pledge-id", &second_id],
    );
    assert!(
        field(&out, "Status            : ").starts_with("Completed"),
        "{out}"
    );
    assert_eq!(out.matches("[released]").count(), 2, "{out}");
    let out = cli(
        &alice_w,
        node,
        &["milestone-pledge-veto", "--group-pledge-id", &second_id],
    );
    assert!(out.contains("has ended"), "{out}");
    // A few more seals pass, and nothing else moves.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(balance(ben, node), n0 + bits("1.5") + bits("1"));
    assert_eq!(balance(alice, node), alice_end);
    assert_eq!(balance(bob, node), bob_end);

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
