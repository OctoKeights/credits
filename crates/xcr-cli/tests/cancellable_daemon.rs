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

//! Cancellable sends end to end on a real daemon process (a local devnet, whose cancel windows
//! may be a few seconds long): a cancel inside the window, a cancel refused after it and the
//! send settling to the recipient, cancels racing settlement across the deadline, and a daemon
//! restart with sends pending. Money is conserved in every case.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::cancellable::{
    CancellableBook, cancel_send_with_seed, list_pending, receipt_message,
    send_cancellable_with_seed, send_outcome,
};
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon};
use xcr_consensus::CancelWindowRules;
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::cancellable_sends::CancellableStatus;
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_CANCELLABLE_DAEMON_DATADIR";
const GRACE: u64 = CancelWindowRules::LOCAL.settle_grace_secs;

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
        .arg("cancellable_sends_on_a_real_daemon")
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

/// Waits until the wall clock reaches `t` (the daemon reads the same clock).
fn wait_until(t: u64) {
    while now() < t {
        std::thread::sleep(Duration::from_millis(100));
    }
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
        other => panic!("unexpected {other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn sum(a: Amount, b: Amount) -> u128 {
    a.bits() as u128 + b.bits() as u128
}

/// Sends `amount` from Alice to Bob with a `window`-second cancel window.
fn send(
    seed: &[u8; 32],
    to: Address,
    amount: Amount,
    window: u64,
    node: SocketAddr,
) -> (Hash32, u64) {
    let (s, resp) = send_cancellable_with_seed(seed, to, amount, window, node).unwrap();
    receipt_message(Ok(resp)).unwrap_or_else(|e| panic!("send refused: {e}"));
    (s.send_id, s.cancel_until_unix)
}

/// Waits until the node reports how `id` ended.
fn wait_outcome(id: &Hash32, sender: &Address, node: SocketAddr) -> CancellableStatus {
    for _ in 0..100 {
        if let Some(s) = send_outcome(id, sender, node) {
            return s;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("send {id} never ended");
}

/// Fires cancels for `id` from three threads, from `start` until the send has ended, while the
/// node settles it on its own clock. Returns how it ended; asserts it ended only one way.
fn race(
    seed: [u8; 32],
    id: Hash32,
    sender: Address,
    start: u64,
    node: SocketAddr,
) -> CancellableStatus {
    wait_until(start);
    let stop = Arc::new(AtomicBool::new(false));
    let threads: Vec<_> = (0..3)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = cancel_send_with_seed(&seed, &id, node);
                    std::thread::sleep(Duration::from_millis(30));
                }
            })
        })
        .collect();
    let outcome = wait_outcome(&id, &sender, node);
    // Keep firing a little past settlement time, then check nothing changed.
    std::thread::sleep(Duration::from_secs(GRACE + 1));
    stop.store(true, Ordering::Relaxed);
    threads.into_iter().for_each(|t| t.join().unwrap());
    let cancelled =
        xcr_sdk::cancellable_sends::cancellable_send_cancel_id(&xcr_cli::cli_chain(), &id, &sender);
    let settled = xcr_sdk::cancellable_sends::cancellable_send_settle_id(&id);
    let on = |h: &Hash32| xcr_cli::community::is_on_chain(h, node).unwrap();
    assert!(
        on(&cancelled) ^ on(&settled),
        "a send must end exactly one way"
    );
    assert_eq!(send_outcome(&id, &sender, node), Some(outcome));
    outcome
}

#[test]
fn cancellable_sends_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_cancellable_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;

    let alice_seed = [0x71; 32];
    let bob_seed = [0x72; 32];
    let (alice, _) =
        cli_init_wallet(&WalletFile::new(dir.join("alice.wallet")), alice_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let alice_seed = xcr_cli::cli_keys_seed(&alice_seed);
    let (bob, _) =
        cli_init_wallet(&WalletFile::new(dir.join("bob.wallet")), bob_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let bob_seed = xcr_cli::cli_keys_seed(&bob_seed);
    let book = dir.join("alice.cancellable");

    // --- 1. Cancel inside the window: the money comes back; Bob never had it. ---
    let (a0, b0) = (balance(alice, node), balance(bob, node));
    let (id, until) = send(&alice_seed, bob, xcr(10), 30, node);
    assert_eq!(
        balance(alice, node),
        a0.checked_sub(xcr(10)).unwrap().checked_sub(fee()).unwrap()
    );
    assert_eq!(balance(bob, node), b0, "pending money is not yet Bob's");
    let incoming = list_pending(&bob, node).unwrap();
    assert_eq!(incoming.len(), 1);
    assert!(!incoming[0].outgoing);
    assert_eq!(incoming[0].status, CancellableStatus::Cancellable);
    assert_eq!(incoming[0].cancel_until_unix, until);
    assert!(incoming[0].describe().contains("not yet yours"));
    assert!(list_pending(&alice, node).unwrap()[0].outgoing);
    // Bob can't cancel it, nor can anyone else.
    let why = receipt_message(cancel_send_with_seed(&bob_seed, &id, node)).unwrap_err();
    assert!(why.contains("only the sender"), "{why}");
    receipt_message(cancel_send_with_seed(&alice_seed, &id, node)).unwrap();
    assert_eq!(balance(alice, node), a0.checked_sub(fee()).unwrap());
    assert_eq!(balance(bob, node), b0);
    assert!(list_pending(&bob, node).unwrap().is_empty());
    assert_eq!(
        send_outcome(&id, &alice, node),
        Some(CancellableStatus::Cancelled)
    );

    // --- 2. After the window: the cancel is refused, and the send settles to Bob. ---
    let (a1, b1) = (balance(alice, node), balance(bob, node));
    let (id, until) = send(&alice_seed, bob, xcr(7), 3, node);
    wait_until(until);
    let why = receipt_message(cancel_send_with_seed(&alice_seed, &id, node)).unwrap_err();
    assert!(why.contains("window has ended"), "{why}");
    assert_eq!(
        list_pending(&bob, node).unwrap()[0].status,
        CancellableStatus::Settling
    );
    assert_eq!(wait_outcome(&id, &alice, node), CancellableStatus::Settled);
    assert_eq!(balance(bob, node), b1.checked_add(xcr(7)).unwrap());
    assert_eq!(
        balance(alice, node),
        a1.checked_sub(xcr(7)).unwrap().checked_sub(fee()).unwrap()
    );

    // --- 3. Cancels racing settlement, from just before and from just after the deadline. ---
    let total = sum(balance(alice, node), balance(bob, node));
    // A cancel runs at the next seal and is judged by that seal's time, and the daemon seals once
    // a second. So the cancels start two seconds early: a seal dated before the deadline is then
    // certain to follow them. One second early, the next seal could already carry the deadline.
    let (id, until) = send(&alice_seed, bob, xcr(5), 3, node);
    assert_eq!(
        race(alice_seed, id, alice, until - 2, node),
        CancellableStatus::Cancelled
    );
    assert_eq!(
        sum(balance(alice, node), balance(bob, node)),
        total - fee().bits() as u128
    );

    let total = sum(balance(alice, node), balance(bob, node));
    let b3 = balance(bob, node);
    let (id, until) = send(&alice_seed, bob, xcr(5), 3, node);
    assert_eq!(
        race(alice_seed, id, alice, until, node),
        CancellableStatus::Settled
    );
    assert_eq!(balance(bob, node), b3.checked_add(xcr(5)).unwrap());
    assert_eq!(
        sum(balance(alice, node), balance(bob, node)),
        total - fee().bits() as u128
    );

    // --- 4. Restart while pending: one send stays cancellable, one settles while it's down. ---
    let (a4, b4) = (balance(alice, node), balance(bob, node));
    let (keep, keep_until) = send(&alice_seed, bob, xcr(4), 120, node);
    let (lapse, lapse_until) = send(&alice_seed, bob, xcr(3), 3, node);
    cli_shutdown_daemon(node).unwrap();
    daemon.wait_clean_exit();
    wait_until(lapse_until + GRACE + 1);

    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    assert_eq!(
        wait_outcome(&lapse, &alice, node),
        CancellableStatus::Settled
    );
    let still = list_pending(&bob, node).unwrap();
    assert_eq!(still.len(), 1);
    assert_eq!(
        (still[0].send_id, still[0].cancel_until_unix),
        (keep, keep_until)
    );
    assert_eq!(balance(bob, node), b4.checked_add(xcr(3)).unwrap());
    receipt_message(cancel_send_with_seed(&alice_seed, &keep, node)).unwrap();
    assert_eq!(
        balance(alice, node),
        a4.checked_sub(xcr(3))
            .unwrap()
            .checked_sub(fee())
            .unwrap()
            .checked_sub(fee())
            .unwrap()
    );

    // The wallet's book remembers what it sent, for "how did it end".
    let (signed, _) = send_cancellable_with_seed(&alice_seed, bob, xcr(1), 600, node).unwrap();
    CancellableBook::remember_made(&book, &alice_seed, &signed);
    assert_eq!(CancellableBook::load(&book, &alice_seed).made.len(), 1);

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
