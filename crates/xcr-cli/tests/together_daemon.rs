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

//! The apps' "Together" features end to end on a real daemon process: group pledges (paid out
//! and refunded), advisory polls, burn receipts anyone can check, and held payments (claimed by
//! an address that wasn't registered, and taken back after expiry). Money moves in every one.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::community::{
    BurnReceipt, CommunityBook, CommunitySnapshot, HeldStatus, PledgeOutcome, PollChoice,
    burn_with_seed, check_burn, community_book_path, group_pledge_close,
    group_pledge_create_with_seed, group_pledge_join_with_seed, held_payment_create_with_seed,
    held_payment_recipient, held_payment_status, list_group_pledges, list_polls,
    poll_create_with_seed, poll_vote_with_seed, polls_allowed, receipt_result, refresh_community,
};
use xcr_cli::{cli_held_payment_claim_with_seed, cli_init_wallet, cli_shutdown_daemon};
use xcr_consensus::NetworkProfile;
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_TOGETHER_DAEMON_DATADIR";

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
        .arg("together_features_on_a_real_daemon")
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

fn total_burned(node: SocketAddr) -> Amount {
    match xcr_cli::cli_get_status(node).unwrap() {
        NodeRpcResponse::Status { total_burned, .. } => total_burned,
        other => panic!("unexpected {other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn ok(resp: std::io::Result<NodeRpcResponse>) -> (Amount, String) {
    receipt_result(resp).unwrap_or_else(|e| panic!("rejected: {e}"))
}

/// Waits until the wall clock reaches `t` (the daemon reads the same clock).
fn wait_until(t: u64) {
    while now() < t {
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn together_features_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_together_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

    let alice_seed = [0x61; 32];
    let bob_seed = [0x62; 32];
    let carol_seed = [0x63; 32]; // never registers before her held payment arrives
    let (alice, _) =
        cli_init_wallet(&WalletFile::new(dir.join("alice.wallet")), alice_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let alice_seed = xcr_cli::cli_keys_seed(&alice_seed);
    let (bob, _) =
        cli_init_wallet(&WalletFile::new(dir.join("bob.wallet")), bob_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let bob_seed = xcr_cli::cli_keys_seed(&bob_seed);
    let carol = xcr_sdk::pocket_keypair(&carol_seed).address();
    let book = community_book_path(&dir, &alice, "practice");

    // --- Group pledge that reaches its goal: everything goes to the beneficiary. ---
    let bob_hex = xcr_sdk::hex_encode(bob.as_bytes());
    let (roof, resp) = group_pledge_create_with_seed(
        &alice_seed,
        &bob_hex,
        "New roof for the hall",
        xcr(5),
        now() + 3_600,
        [1; 16],
        node,
    )
    .unwrap();
    ok(Ok(resp));
    CommunityBook::remember_pledge(&book, &alice_seed, &roof);
    let (a0, b0) = (balance(alice, node), balance(bob, node));
    ok(group_pledge_join_with_seed(
        &alice_seed,
        &roof,
        xcr(3),
        [2; 16],
        node,
    ));
    ok(group_pledge_join_with_seed(
        &bob_seed,
        &roof,
        xcr(2),
        [3; 16],
        node,
    ));
    assert_eq!(
        balance(alice, node),
        a0.checked_sub(xcr(3)).unwrap().checked_sub(fee).unwrap()
    );
    let roof_view = list_group_pledges(node)
        .unwrap()
        .into_iter()
        .find(|p| p.id == roof)
        .unwrap();
    assert_eq!(roof_view.pledged, xcr(5));
    assert!(
        roof_view.can_close(now()),
        "goal met, so it can close early"
    );
    let (paid, _) = ok(group_pledge_close(&roof, node));
    assert_eq!(paid, xcr(5));
    // Bob pledged 2 (+fee) and received all 5.
    assert_eq!(
        balance(bob, node),
        b0.checked_sub(xcr(2))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
            .checked_add(xcr(5))
            .unwrap()
    );

    // --- Group pledge that misses its goal: every backer is refunded. ---
    let deadline = now() + 8;
    let (bus, resp) = group_pledge_create_with_seed(
        &alice_seed,
        &bob_hex,
        "Minibus",
        xcr(50),
        deadline,
        [4; 16],
        node,
    )
    .unwrap();
    ok(Ok(resp));
    let before = balance(alice, node);
    ok(group_pledge_join_with_seed(
        &alice_seed,
        &bus,
        xcr(4),
        [5; 16],
        node,
    ));
    assert_eq!(
        balance(alice, node),
        before
            .checked_sub(xcr(4))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );
    let early = receipt_result(group_pledge_close(&bus, node));
    assert!(
        early.is_err(),
        "can't refund before the deadline: {early:?}"
    );
    wait_until(deadline + 1);
    ok(group_pledge_close(&bus, node));
    assert_eq!(
        balance(alice, node),
        before.checked_sub(fee).unwrap(),
        "refunded in full"
    );
    let outcomes: Vec<_> = list_group_pledges(node)
        .unwrap()
        .into_iter()
        .map(|p| (p.id, p.outcome))
        .collect();
    assert!(outcomes.contains(&(roof, PledgeOutcome::Funded)));
    assert!(outcomes.contains(&(bus, PledgeOutcome::Refunded)));

    // --- Polls: advisory, on this local network only. ---
    assert!(polls_allowed(NetworkProfile::LocalDevnet, 0));
    assert!(!polls_allowed(NetworkProfile::Mainnet, 0));
    let (poll, resp) = poll_create_with_seed(
        &alice_seed,
        "Keep the hall open on Sundays?",
        "public_goods_signal",
        0,
        now() + 3_600,
        [6; 16],
        node,
    )
    .unwrap();
    ok(Ok(resp));
    ok(poll_vote_with_seed(&bob_seed, &poll, PollChoice::Yes, node));
    let (polls, _) = list_polls(node).unwrap();
    let p = polls.iter().find(|p| p.id == poll).unwrap();
    assert!(p.yes > 0 && p.no == 0, "{p:?}");
    // A poll about the money supply is refused outright.
    assert!(
        poll_create_with_seed(
            &alice_seed,
            "More coins",
            "max_supply",
            1,
            now() + 60,
            [7; 16],
            node
        )
        .is_err()
    );

    // --- Burn receipts: destroy 1 XCR, then anyone checks the receipt. ---
    let burned0 = total_burned(node);
    let before = balance(alice, node);
    let (receipt, resp) = burn_with_seed(
        &alice_seed,
        None,
        xcr(1).bits(),
        "for the commons",
        [8; 16],
        node,
    )
    .unwrap();
    ok(Ok(resp));
    CommunityBook::remember_burn(&book, &alice_seed, &receipt);
    assert_eq!(
        balance(alice, node),
        before
            .checked_sub(xcr(1))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );
    assert!(total_burned(node) >= burned0.checked_add(xcr(1)).unwrap());
    let check = check_burn(&receipt.to_uri(), node).unwrap();
    assert!(check.on_chain);
    assert!(
        check.summary().starts_with("Confirmed on chain"),
        "{}",
        check.summary()
    );
    assert!(
        check_burn(&receipt.burn_id().to_hex(), node)
            .unwrap()
            .on_chain
    );
    let doctored = BurnReceipt {
        amount: xcr(100).bits(),
        ..receipt.clone()
    };
    assert!(!check_burn(&doctored.to_uri(), node).unwrap().on_chain);

    // --- Held payments: Carol isn't registered; she claims, and her pocket is created. ---
    let carol_hex = xcr_sdk::hex_encode(carol.as_bytes());
    let to_carol =
        held_payment_recipient(&xcr_sdk::format_payable_address(&carol), node).unwrap();
    assert_eq!(to_carol, carol);
    let before = balance(alice, node);
    let (rec, resp) =
        held_payment_create_with_seed(&alice_seed, carol, xcr(2), now() + 3_600, [9; 16], node)
            .unwrap();
    ok(Ok(resp));
    CommunityBook::remember_held(&book, &alice_seed, &rec);
    assert_eq!(
        balance(alice, node),
        before
            .checked_sub(xcr(2))
            .unwrap()
            .checked_sub(fee)
            .unwrap()
    );
    assert_eq!(held_payment_status(&rec, &alice, node), HeldStatus::Waiting);
    assert_eq!(balance(carol, node), Amount::ZERO);
    let (got, _) = ok(cli_held_payment_claim_with_seed(
        &carol_seed,
        &rec.claim_id.to_hex(),
        node,
    ));
    assert_eq!(got, xcr(2));
    assert_eq!(balance(carol, node), xcr(2));
    assert_eq!(held_payment_status(&rec, &alice, node), HeldStatus::Claimed);

    // --- Held payment nobody claims: it returns to Alice, but only after it expires. ---
    // The expiry leaves room for two seals: the one that creates the payment and the one that
    // runs the early attempt to take it back, each at its own seal's time.
    let expiry = now() + 8;
    let (rec2, resp) =
        held_payment_create_with_seed(&alice_seed, carol, xcr(1), expiry, [10; 16], node).unwrap();
    ok(Ok(resp));
    CommunityBook::remember_held(&book, &alice_seed, &rec2);
    let too_soon = receipt_result(cli_held_payment_claim_with_seed(
        &alice_seed,
        &rec2.claim_id.to_hex(),
        node,
    ));
    assert!(too_soon.is_err(), "taken back before expiry: {too_soon:?}");
    // After the expiry the network returns it by itself at the next seal; Alice does nothing.
    let before = balance(alice, node);
    wait_until(expiry + 1);
    let refunded_by = now() + 120;
    while held_payment_status(&rec2, &alice, node) == HeldStatus::Waiting {
        assert!(
            now() < refunded_by,
            "the expired held payment was never refunded"
        );
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert_eq!(balance(alice, node), before.checked_add(xcr(1)).unwrap());
    // Asking for it again by hand pays nothing more.
    let _ = cli_held_payment_claim_with_seed(&alice_seed, &rec2.claim_id.to_hex(), node);
    assert_eq!(balance(alice, node), before.checked_add(xcr(1)).unwrap());
    assert_eq!(
        held_payment_status(&rec2, &alice, node),
        HeldStatus::Reclaimed
    );

    // --- What the apps' "Together" screen sees after one refresh. ---
    let snap = refresh_community(
        &CommunitySnapshot::default(),
        &alice_seed,
        &book,
        NetworkProfile::LocalDevnet,
        0,
        node,
    );
    assert!(snap.loaded && snap.error.is_none(), "{:?}", snap.error);
    assert!(snap.is_mine(&roof) && !snap.is_mine(&bus));
    assert!(snap.polls_allowed && snap.polls.iter().any(|p| p.id == poll));
    let statuses: Vec<_> = snap.held.iter().map(|h| h.status).collect();
    assert_eq!(statuses, vec![HeldStatus::Reclaimed, HeldStatus::Claimed]);
    assert_eq!(snap.burns, vec![receipt]);
    // The same network shown as mainnet would show no polls at all.
    let main = refresh_community(&snap, &alice_seed, &book, NetworkProfile::Mainnet, 0, node);
    assert!(!main.polls_allowed && main.polls.is_empty());

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
