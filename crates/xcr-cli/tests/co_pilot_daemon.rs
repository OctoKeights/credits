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

//! The new-recipient shield and the co-pilot end to end on a real daemon process (a local
//! devnet): a known contact and a small amount are paid instantly; a large first payment leaves
//! as a cancellable send whichever way it is sent, and no send path gets around the shield; the
//! co-pilot's wallet receives and decrypts the note, checks it against the network, and asks
//! for the send to be undone; the owner's wallet shows the request and undoes it; an undo code
//! undoes one send without any key. The co-pilot never gains anything it could spend.

use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::cancellable::{
    cancel_send_with_seed, list_pending, receipt_message, send_cancellable_with_seed, send_outcome,
};
use xcr_cli::co_pilot::{
    GuardedSend, NOTE_CARRIER_BITS, ShieldTo, WatchedStatus, add_ward, cancel_shielded,
    clear_co_pilot, cli_co_pilot_path, gate, load_book, request_undo, send_with_shield,
    set_co_pilot, set_shield, shield_route, sync, undo_with_code, watched_sends,
};
use xcr_cli::{
    SafeSendOutcome, cli_free_transfer, cli_init_wallet, cli_parallel_lane_pay,
    cli_send_bulletproof_payment_with_memo, cli_send_multi_payout, cli_shutdown_daemon,
    load_wallet_seed,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::Recipient;
use xcr_sdk::cancellable_sends::CancellableStatus;
use xcr_sdk::co_pilot::{
    ChangeOutcome, CoPilotBook, CoPilotMemo, DEFAULT_SHIELD_WINDOW_SECS, ShieldPolicy,
    ShieldReason, UndoCode,
};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_CO_PILOT_DAEMON_DATADIR";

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
        .arg("the_shield_and_the_co_pilot_on_a_real_daemon")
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
        other => panic!("unexpected {other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn hex(a: &Address) -> String {
    format!("xcr1_{}", xcr_sdk::hex_encode(a.as_bytes()))
}

fn stealth_uri(seed: &[u8; 32]) -> String {
    xcr_sdk::stealth_keypair(seed).meta_address().to_uri()
}

fn refused(r: io::Result<impl std::fmt::Debug>) -> String {
    let e = r.expect_err("the shield must stop this");
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    e.to_string()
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

/// The `Send ID` line of a command's output.
fn send_id_in(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("Send ID        : "))
        .unwrap_or_else(|| panic!("no send id in:\n{stdout}"))
        .trim()
        .to_owned()
}

/// The commands people type: `shield-*`, `copilot-*`, and `pay`/`pay-free` behind the shield.
fn the_same_through_the_xcr_cli_binary(dir: &Path, node: SocketAddr, carol_w: &Path) {
    let erin_w = dir.join("erin.wallet");
    let frank_w = dir.join("frank.wallet");
    // The binary runs for the daemon's devnet (`--devnet`): a wallet signs for one network only.
    let (erin, _) =
        cli_init_wallet(&WalletFile::new(&erin_w), xcr_sdk::new_master_seed(), node).unwrap();
    let (frank, _) =
        cli_init_wallet(&WalletFile::new(&frank_w), xcr_sdk::new_master_seed(), node).unwrap();
    let erin_seed = load_wallet_seed(&erin_w).unwrap();
    let frank_seed = load_wallet_seed(&frank_w).unwrap();
    let carol_seed = load_wallet_seed(carol_w).unwrap();
    let frank_hex = hex(&frank);

    let out = cli(&erin_w, node, &["shield-status"]);
    assert!(out.contains("New-recipient shield: off."), "{out}");
    let out = cli(&erin_w, node, &["shield-set", "--amount", "5"]);
    assert!(out.contains("in force now"), "{out}");
    assert!(out.contains("undo for 4 hours"), "{out}");
    assert!(out.contains("from 3 seconds to 24 hours"), "{out}");
    let out = cli(
        &erin_w,
        node,
        &[
            "copilot-set",
            "--to",
            &stealth_uri(&carol_seed),
            "--name",
            "Carol",
        ],
    );
    assert!(out.contains("in force now"), "{out}");
    cli(
        carol_w,
        node,
        &[
            "copilot-watch",
            "--to",
            &hex(&erin),
            "--address",
            &stealth_uri(&erin_seed),
            "--name",
            "Erin",
        ],
    );

    // `pay-free` to a stranger at the threshold: the shield sends it cancellable.
    let (e0, f0) = (balance(erin, node), balance(frank, node));
    let out = cli(
        &erin_w,
        node,
        &["pay-free", "--to", &frank_hex, "--amount", "6"],
    );
    assert!(
        out.contains("Shield         : Your new-recipient shield sent"),
        "{out}"
    );
    assert!(out.contains("Cancel window  : 4 hours"), "{out}");
    assert!(out.contains("Carol has been told"), "{out}");
    let id = send_id_in(&out);
    assert_eq!(balance(frank, node), f0, "not Frank's yet");
    assert!(cli(&erin_w, node, &["pending-sends"]).contains(&id));
    // `pay` to his private address can't be made cancellable: refused, nothing sent.
    let (ok, _, err) = try_cli(
        &erin_w,
        node,
        &[
            "pay",
            "--public",
            "--to",
            &stealth_uri(&frank_seed),
            "--amount",
            "6",
        ],
    );
    assert!(!ok && err.contains("can't take one"), "{err}");
    let batch = format!("{}:6", stealth_uri(&frank_seed));
    let (ok, _, err) = try_cli(&erin_w, node, &["pay-multi", "--batch", &batch]);
    assert!(!ok && err.contains("new-recipient shield"), "{err}");
    // Small amounts still go the usual way.
    let out = cli(
        &erin_w,
        node,
        &["pay-free", "--to", &frank_hex, "--amount", "1"],
    );
    assert!(out.contains("Zero-Fee Pay   : true"), "{out}");
    assert_eq!(balance(frank, node), f0.checked_add(xcr(1)).unwrap());

    // Switching it off waits; changing one's mind withdraws the request.
    let out = cli(&erin_w, node, &["shield-off"]);
    assert!(out.contains("takes effect in 4 h"), "{out}");
    assert!(out.contains("In force: on."), "{out}");
    let out = cli(&erin_w, node, &["shield-status"]);
    assert!(out.contains("Waiting, in force in"), "{out}");
    assert!(out.contains("Co-pilot: Carol"), "{out}");
    let (ok, _, err) = try_cli(
        &erin_w,
        node,
        &["held-payment-create", "--to", &frank_hex, "--amount", "6"],
    );
    assert!(!ok && err.contains("new-recipient shield"), "{err}");
    assert!(cli(&erin_w, node, &["shield-keep"]).contains("Withdrawn"));
    assert!(!cli(&erin_w, node, &["shield-status"]).contains("Waiting"));

    // Carol checks, sees it, and asks Erin to undo it; Erin's wallet shows that and undoes it.
    let out = cli(carol_w, node, &["copilot-check"]);
    assert!(
        out.contains(&id) && out.contains("Erin is sending"),
        "{out}"
    );
    assert!(out.contains("it can be undone for"), "{out}");
    let out = cli(carol_w, node, &["copilot-ask-undo", "--send-id", &id]);
    assert!(out.contains("Asked Erin to undo"), "{out}");
    let out = cli(&erin_w, node, &["copilot-check"]);
    assert!(out.contains("Your co-pilot asks you to undo"), "{out}");
    assert!(
        out.contains(&format!("cancel-send --send-id {id}")),
        "{out}"
    );
    let out = cli(&erin_w, node, &["cancel-send", "--send-id", &id]);
    assert!(out.contains("Cancelled"), "{out}");
    assert!(cli(carol_w, node, &["copilot-check"]).contains("undone, the money is back"));

    // An undo code, written to a file and used from another wallet's command line.
    let out = cli(
        &erin_w,
        node,
        &[
            "send-cancellable",
            "--to",
            &frank_hex,
            "--amount",
            "6",
            "--window",
            "10m",
        ],
    );
    // Asked for 10 minutes; the shield's 4 hours apply.
    assert!(out.contains("Cancel window  : 4 hours"), "{out}");
    let id = send_id_in(&out);
    let code_file = dir.join("undo.code");
    let code_path = code_file.display().to_string();
    cli(
        &erin_w,
        node,
        &["copilot-undo-code", "--send-id", &id, "--out", &code_path],
    );
    assert!(
        fs::read_to_string(&code_file)
            .unwrap()
            .starts_with("xcrundo1_")
    );
    let before = balance(erin, node);
    let out = cli(carol_w, node, &["copilot-undo", "--code", &code_path]);
    assert!(out.contains("Undone"), "{out}");
    assert_eq!(balance(erin, node), before.checked_add(xcr(6)).unwrap());
    // Used again it changes nothing: a send is undone once.
    let out = cli(carol_w, node, &["copilot-undo", "--code", &code_path]);
    assert!(out.contains("already cancelled"), "{out}");
    assert_eq!(balance(erin, node), before.checked_add(xcr(6)).unwrap());
    // Erin is out 1 XCR to Frank, fees and note carriers, and nothing else.
    assert_eq!(balance(frank, node), f0.checked_add(xcr(1)).unwrap());
    assert!(e0.bits() - balance(erin, node).bits() < xcr(1).bits() + 200);
}

#[test]
fn the_shield_and_the_co_pilot_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_co_pilot_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;

    // Alice owns the wallet the shield protects. Carol is her co-pilot. Bob is someone Alice
    // has paid for years. Mallory and Dave are strangers.
    let wallet = |name: &str| dir.join(format!("{name}.wallet"));
    let (alice_w, carol_w, bob_w, mallory_w, dave_w) = (
        wallet("alice"),
        wallet("carol"),
        wallet("bob"),
        wallet("mallory"),
        wallet("dave"),
    );
    let (alice, _) = cli_init_wallet(&WalletFile::new(&alice_w), [0xA1; 32], node).unwrap();
    let (carol, _) =
        cli_init_wallet(&WalletFile::new(&carol_w), xcr_sdk::new_master_seed(), node).unwrap();
    let (bob, _) = cli_init_wallet(&WalletFile::new(&bob_w), [0xB1; 32], node).unwrap();
    let (mallory, _) = cli_init_wallet(&WalletFile::new(&mallory_w), [0x3A; 32], node).unwrap();
    let (dave, _) = cli_init_wallet(&WalletFile::new(&dave_w), [0xD1; 32], node).unwrap();
    // Opening a wallet file is what tells the process where its shield settings live.
    let alice_seed = load_wallet_seed(&alice_w).unwrap();
    let carol_seed = load_wallet_seed(&carol_w).unwrap();
    let mallory_seed = load_wallet_seed(&mallory_w).unwrap();
    let alice_book = cli_co_pilot_path(&alice_w);
    let carol_book = cli_co_pilot_path(&carol_w);

    // --- 0. Before the shield: Alice paid Bob long ago, and everything is instant. ---
    assert_eq!(
        shield_route(&alice_seed, &hex(&mallory), xcr(15), node).unwrap(),
        None
    );
    let mut book = CoPilotBook::load(&alice_book, &alice_seed).unwrap();
    book.remember_paid(&[hex(&bob)], now() - 30 * 86_400);
    book.save(&alice_book, &alice_seed).unwrap();

    // --- 1. Alice turns the shield on (5 XCR, the default 4 hours) and names Carol. ---
    let (outcome, book) = set_shield(
        &alice_book,
        &alice_seed,
        ShieldPolicy {
            enabled: true,
            threshold: xcr(5),
            window_secs: DEFAULT_SHIELD_WINDOW_SECS,
        },
    )
    .unwrap();
    assert_eq!(outcome, ChangeOutcome::Immediate);
    assert_eq!(book.active.window_secs, 4 * 3_600);
    assert_eq!(
        set_co_pilot(
            &alice_book,
            &alice_seed,
            "Carol",
            &stealth_uri(&carol_seed),
            node
        )
        .unwrap(),
        ChangeOutcome::Immediate
    );
    // Carol's wallet watches over Alice.
    assert_eq!(
        add_ward(
            &carol_book,
            &carol_seed,
            "Alice",
            &hex(&alice),
            &stealth_uri(&alice_seed),
            node
        )
        .unwrap(),
        alice
    );

    // --- 2. A known contact is paid instantly, however much. ---
    let (a0, b0) = (balance(alice, node), balance(bob, node));
    assert_eq!(
        shield_route(&alice_seed, &hex(&bob), xcr(8), node).unwrap(),
        None
    );
    match send_with_shield(
        &alice_seed,
        &Recipient::Pocket(hex(&bob)),
        xcr(8),
        fee(),
        "",
        now(),
        node,
    )
    .unwrap()
    {
        GuardedSend::Sent(SafeSendOutcome::FreeTransfer { .. }) => {}
        other => panic!("a known contact must be paid instantly, got {other:?}"),
    }
    assert_eq!(balance(bob, node), b0.checked_add(xcr(8)).unwrap());
    assert_eq!(balance(alice, node), a0.checked_sub(xcr(8)).unwrap());
    assert!(list_pending(&bob, node).unwrap().is_empty());

    // --- 3. A small amount to a stranger is instant too. ---
    let a1 = balance(alice, node);
    let small = cli_send_bulletproof_payment_with_memo(
        &WalletFile::new(&alice_w),
        stealth_uri(&mallory_seed).as_bytes(),
        xcr(1),
        fee(),
        "coffee",
        node,
    )
    .unwrap();
    assert!(
        matches!(
            small,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "{small:?}"
    );
    assert_eq!(
        balance(alice, node),
        a1.checked_sub(xcr(1)).unwrap().checked_sub(fee()).unwrap()
    );

    // --- 4. A large first payment: no send path lets it leave instantly. ---
    let (a2, m2) = (balance(alice, node), balance(mallory, node));
    let why = refused(cli_free_transfer(
        &WalletFile::new(&alice_w),
        &hex(&mallory),
        xcr(6),
        now(),
        node,
    ));
    assert!(why.contains("new-recipient shield"), "{why}");
    refused(cli_parallel_lane_pay(
        &WalletFile::new(&alice_w),
        &hex(&mallory),
        7,
        xcr(6),
        node,
    ));
    // Privately to the address Alice paid one coin a moment ago: paying a little first doesn't
    // make a stranger known.
    let why = refused(cli_send_bulletproof_payment_with_memo(
        &WalletFile::new(&alice_w),
        stealth_uri(&mallory_seed).as_bytes(),
        xcr(6),
        fee(),
        "",
        node,
    ));
    assert!(why.contains("a short while ago"), "{why}");
    // One leg of a batch.
    let batch = format!("{}:6:invoice", stealth_uri(&mallory_seed));
    refused(cli_send_multi_payout(
        &WalletFile::new(&alice_w),
        &batch,
        node,
    ));
    // A link anyone could collect.
    refused(gate(&alice_seed, &ShieldTo::nobody(), xcr(6)));
    // A private address can't take a cancellable send, so the shield refuses instead of
    // letting it through.
    let why = refused(shield_route(
        &alice_seed,
        &stealth_uri(&mallory_seed),
        xcr(6),
        node,
    ));
    assert!(why.contains("can't take one"), "{why}");
    // A cancellable send by hand with a shorter window than the shield's.
    let why = refused(send_cancellable_with_seed(
        &alice_seed,
        mallory,
        xcr(6),
        600,
        node,
    ));
    assert!(why.contains("at least 4 hours"), "{why}");
    assert_eq!((balance(alice, node), balance(mallory, node)), (a2, m2));

    // Turning the shield off, raising the amount or dropping the co-pilot doesn't help either:
    // each waits a whole window.
    let (outcome, _) = set_shield(&alice_book, &alice_seed, ShieldPolicy::default()).unwrap();
    let ChangeOutcome::Delayed { effective_unix } = outcome else {
        panic!("turning the shield off must wait, got {outcome:?}");
    };
    assert!(effective_unix >= now() + 4 * 3_600 - 10);
    assert!(matches!(
        clear_co_pilot(&alice_book, &alice_seed).unwrap(),
        ChangeOutcome::Delayed { .. }
    ));
    refused(cli_free_transfer(
        &WalletFile::new(&alice_w),
        &hex(&mallory),
        xcr(6),
        now(),
        node,
    ));

    // --- 5. Sent through the shield, it leaves as a cancellable send and Carol is told. ---
    let shielded = match send_with_shield(
        &alice_seed,
        &Recipient::Pocket(hex(&mallory)),
        xcr(6),
        fee(),
        "",
        now(),
        node,
    )
    .unwrap()
    {
        GuardedSend::Shielded(s) => *s,
        other => panic!("a large first payment must be shielded, got {other:?}"),
    };
    let id = shielded.send.send_id;
    assert_eq!(shielded.reason, ShieldReason::NewRecipient);
    assert_eq!(shielded.window_secs, 4 * 3_600);
    assert_eq!(shielded.co_pilot.as_deref(), Some("Carol"));
    assert_eq!(
        shielded.note_parts_sent, 2,
        "both halves of the note reached Carol"
    );
    assert!(shielded.describe().contains("Carol has been told"));
    // The money left Alice, but it is not Mallory's.
    assert_eq!(balance(mallory, node), m2);
    let note_cost = 2 * (NOTE_CARRIER_BITS + MIN_BASE_FEE_BITS);
    assert_eq!(
        balance(alice, node).bits(),
        a2.bits() - xcr(6).bits() - fee().bits() - note_cost
    );
    let pending = list_pending(&mallory, node).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].send_id, id);
    assert_eq!(pending[0].status, CancellableStatus::Cancellable);
    assert!(pending[0].cancel_secs_left > 4 * 3_600 - 60);

    // --- 6. Carol's wallet receives the note, decrypts it and checks it with the network. ---
    // Mallory also sends Carol a made-up note, to see if her wallet will act on it.
    let fake_id = Hash32::from_bytes([0xEE; 32]);
    let fake = CoPilotMemo::NoteSend {
        send_id: fake_id,
        amount: xcr(999),
        cancel_until_unix: now() + 3_600,
    };
    cli_send_bulletproof_payment_with_memo(
        &WalletFile::new(&mallory_w),
        stealth_uri(&carol_seed).as_bytes(),
        Amount::from_bits(1),
        fee(),
        &fake.to_text(),
        node,
    )
    .unwrap();
    let c0 = balance(carol, node);
    let report = sync(&carol_book, &carol_seed, Some(&carol_w), node).unwrap();
    assert_eq!(report.new_note_memos, 3, "two halves from Alice, one fake");
    let watched = watched_sends(&carol_book, &carol_seed, node).unwrap();
    assert_eq!(watched.len(), 2);
    let real = watched.iter().find(|w| w.note.send_id == id).unwrap();
    assert_eq!(real.from.as_deref(), Some("Alice"));
    assert_eq!(real.note.recipient, Some(mallory));
    assert_eq!(real.note.amount, xcr(6));
    assert_eq!(real.note.cancel_until_unix, shielded.send.cancel_until_unix);
    assert!(matches!(real.status, WatchedStatus::CanBeUndone { .. }));
    assert!(
        real.describe().contains("Alice is sending"),
        "{}",
        real.describe()
    );
    let forged = watched.iter().find(|w| w.note.send_id == fake_id).unwrap();
    assert_eq!(forged.status, WatchedStatus::Unconfirmed);
    assert!(request_undo(&carol_book, &carol_seed, &fake_id, node).is_err());
    // All Carol's wallet got is what was left of Alice's two carriers after collecting them:
    // two bits. (Mallory's one-bit output is too small to collect.)
    assert_eq!(balance(carol, node).bits(), c0.bits() + 2);
    // A second check finds nothing new.
    assert_eq!(
        sync(&carol_book, &carol_seed, Some(&carol_w), node)
            .unwrap()
            .new_note_memos,
        0
    );

    // --- 7. Carol can't cancel it herself: the network takes a cancel from the sender only. ---
    let why = receipt_message(cancel_send_with_seed(&carol_seed, &id, node)).unwrap_err();
    assert!(why.contains("only the sender"), "{why}");
    assert_eq!(list_pending(&mallory, node).unwrap().len(), 1);

    // --- 8. Carol asks Alice's wallet to undo it; Alice's wallet shows the request. ---
    request_undo(&carol_book, &carol_seed, &id, node).unwrap();
    // Mallory asks too, with a token she had to guess: Alice's wallet ignores it.
    let guess = CoPilotMemo::UndoRequest {
        send_id: id,
        undo_token: [7; 10],
    };
    let a3 = balance(alice, node);
    cli_send_bulletproof_payment_with_memo(
        &WalletFile::new(&mallory_w),
        stealth_uri(&alice_seed).as_bytes(),
        Amount::from_bits(1),
        fee(),
        &guess.to_text(),
        node,
    )
    .unwrap();
    assert!(
        load_book(&alice_book, &alice_seed)
            .unwrap()
            .open_undo_requests(now())
            .is_empty()
    );
    let report = sync(&alice_book, &alice_seed, Some(&alice_w), node).unwrap();
    assert_eq!(report.new_undo_requests, 1);
    let book = load_book(&alice_book, &alice_seed).unwrap();
    let requests = book.open_undo_requests(now());
    assert_eq!(requests.len(), 1);
    assert_eq!((requests[0].send_id, requests[0].amount), (id, xcr(6)));
    assert_eq!(
        balance(alice, node).bits(),
        a3.bits() + 1,
        "Carol's carrier, collected; Mallory's bit is too small to collect"
    );

    // --- 9. One confirmation: Alice's wallet undoes it. The money is back; Mallory got nothing. ---
    let a4 = balance(alice, node);
    cancel_shielded(&alice_seed, &id, node).unwrap();
    assert_eq!(balance(alice, node), a4.checked_add(xcr(6)).unwrap());
    // Mallory is down what her two fake memos cost her, and up nothing.
    assert_eq!(
        balance(mallory, node).bits(),
        m2.bits() - 2 * (1 + MIN_BASE_FEE_BITS)
    );
    assert!(list_pending(&mallory, node).unwrap().is_empty());
    assert_eq!(
        send_outcome(&id, &alice, node),
        Some(CancellableStatus::Cancelled)
    );
    let book = load_book(&alice_book, &alice_seed).unwrap();
    assert!(book.open_undo_requests(now()).is_empty());
    assert!(
        book.shielded
            .iter()
            .any(|s| s.send_id == id && s.cancelled_unix.is_some())
    );
    let watched = watched_sends(&carol_book, &carol_seed, node).unwrap();
    let real = watched.iter().find(|w| w.note.send_id == id).unwrap();
    assert_eq!(real.status, WatchedStatus::Undone);
    // An undone payment didn't make Mallory someone Alice knows.
    refused(cli_free_transfer(
        &WalletFile::new(&alice_w),
        &hex(&mallory),
        xcr(6),
        now(),
        node,
    ));

    // --- 10. An undo code: the owner's signed cancel of one send, usable by anyone, for
    //         nothing but undoing that send. ---
    let (a5, d5) = (balance(alice, node), balance(dave, node));
    let shielded = shield_route(&alice_seed, &hex(&dave), xcr(5), node)
        .unwrap()
        .expect("at the threshold a first payment is shielded");
    let dave_id = shielded.send.send_id;
    let code = UndoCode::parse(&shielded.undo_code).unwrap();
    assert!(code.verify(&xcr_cli::cli_chain()));
    assert_eq!((code.send_id, code.sender), (dave_id, alice));
    // Pointed at another send it is worthless.
    let mut bent = code.clone();
    bent.send_id = id;
    assert!(undo_with_code(&bent.to_code(), node).is_err());
    assert_eq!(list_pending(&dave, node).unwrap().len(), 1);
    // Used as it is, from a process holding no key at all, it undoes the send: the money goes
    // back to Alice and nowhere else.
    let alice_before = balance(alice, node);
    let carol_before = balance(carol, node);
    undo_with_code(&shielded.undo_code, node).unwrap();
    assert_eq!(
        balance(alice, node),
        alice_before.checked_add(xcr(5)).unwrap()
    );
    assert_eq!(balance(carol, node), carol_before);
    assert_eq!(balance(dave, node), d5);
    assert!(list_pending(&dave, node).unwrap().is_empty());
    assert_eq!(
        send_outcome(&dave_id, &alice, node),
        Some(CancellableStatus::Cancelled)
    );
    // Net of the whole episode: fees and the notes' carrier bits, nothing else.
    assert!(balance(alice, node) < a5);
    assert_eq!(
        a5.bits() - balance(alice, node).bits(),
        fee().bits() + 2 * (NOTE_CARRIER_BITS + MIN_BASE_FEE_BITS)
    );

    the_same_through_the_xcr_cli_binary(&dir, node, &carol_w);

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
