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

//! PIN cash links end to end on a real daemon process: a link is made, claimed with its PIN by
//! a wallet that was never registered and swept into it; a wrong PIN and a copied claim move
//! nothing; and a link nobody claims is taken back by its sender, but only after it expires.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::cash_links::{
    CashLinkClaimError, CashLinkState, CashLinkTerms, cash_link_claim_with_seed,
    cash_link_create_with_seed, cash_link_needs_take_back, cash_link_state,
    cash_link_take_back_with_seed, read_cash_link,
};
use xcr_cli::community::{HeldPaymentView, HeldStatus, held_payment_status, receipt_result};
use xcr_cli::{cli_init_wallet, cli_shutdown_daemon};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::{
    CASH_LINK_DEFAULT_KDF_ROUNDS, CashLinkError, cash_link_address, held_payment_claim_digest,
    sign_cash_link_claim, sign_self_contained,
};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_CASH_LINKS_DAEMON_DATADIR";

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
        .arg("cash_links_on_a_real_daemon")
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

/// A Pocket's balance, or `None` when the address has no Pocket.
fn pocket(addr: Address, node: SocketAddr) -> Option<Amount> {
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
        } => Some(balance),
        NodeRpcResponse::PocketInfo { found: false, .. } => None,
        other => panic!("unexpected {other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

/// Waits until the wall clock reaches `t` (the daemon reads the same clock).
fn wait_until(t: u64) {
    while now() < t {
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn cash_links_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }

    let dir = env::temp_dir().join(format!("xcr_cash_links_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let daemon = spawn_daemon(&dir);
    let node = daemon.addr;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let two_fees = fee.checked_add(fee).unwrap();

    let (alice, _) =
        cli_init_wallet(&WalletFile::new(dir.join("alice.wallet")), [0x71; 32], node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let alice_seed = xcr_cli::cli_keys_seed(&[0x71; 32]);
    // Carol has only a seed: no wallet file, no Pocket, nothing on chain.
    let carol_seed = [0x73; 32];
    let carol = xcr_sdk::pocket_keypair(&carol_seed).address();
    let mallory_seed = [0x74; 32];
    let mallory = xcr_sdk::pocket_keypair(&mallory_seed).address();
    assert_eq!(pocket(carol, node), None);

    // --- Alice makes a link for 3 XCR with a PIN, at the default derivation cost. ---
    let before = pocket(alice, node).unwrap();
    let made = cash_link_create_with_seed(
        &alice_seed,
        xcr(3),
        CashLinkTerms {
            pin: Some("4821"),
            expiry_unix: now() + 3_600,
            host: "xcr-credits.com",
            kdf_rounds: CASH_LINK_DEFAULT_KDF_ROUNDS,
        },
        node,
    )
    .unwrap();
    assert_eq!(made.total_cost, xcr(3).checked_add(two_fees).unwrap());
    assert_eq!(
        pocket(alice, node).unwrap(),
        before.checked_sub(made.total_cost).unwrap()
    );
    assert!(made.url.starts_with("https://xcr-credits.com/claim#k="));
    assert!(made.text.starts_with("xcrcash1_"));
    // The one-time account does not exist until the link is claimed.
    assert_eq!(pocket(made.record.recipient, node), None);
    assert_eq!(
        held_payment_status(&made.record, &alice, node),
        HeldStatus::Waiting
    );

    // --- What Carol's wallet can tell from the link alone. ---
    let link = read_cash_link(&made.url).unwrap();
    assert_eq!(link, read_cash_link(&made.text).unwrap());
    assert!(link.pin_required);
    assert_eq!(link.sender, alice);
    assert_eq!(link.net_amount(fee), Some(xcr(3)));
    assert_eq!(
        cash_link_state(&link, None, node).unwrap(),
        CashLinkState::Funded
    );

    // --- Without the PIN, with a wrong PIN, and by copying a claim: nothing moves. ---
    assert_eq!(
        cash_link_claim_with_seed(&mallory_seed, &link, None, node).unwrap_err(),
        CashLinkClaimError::Link(CashLinkError::PinRequired)
    );
    assert_eq!(
        cash_link_claim_with_seed(&mallory_seed, &link, Some("0000"), node).unwrap_err(),
        CashLinkClaimError::WrongPin
    );
    // A wrong PIN and "not claimed yet" look the same from outside.
    assert_eq!(
        cash_link_state(&link, Some(Some("0000")), node).unwrap(),
        CashLinkState::Funded
    );
    // Mallory watches Carol's claim go by and resubmits it with herself as the one to pay. The
    // node wants a signature by the paid address's own key over a digest naming that address,
    // and pays only the address the sender named.
    let one_time_seed = link.claim_seed(Some("4821")).unwrap();
    let one_time = cash_link_address(&one_time_seed);
    assert_eq!(one_time, made.record.recipient);
    let observed = sign_cash_link_claim(&xcr_cli::cli_chain(), &one_time_seed, &link.claim_id);
    let copied = receipt_result(rpc_call(
        node,
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id: observed.claim_id,
            actor: mallory,
            actor_pubkey: observed.actor_pubkey,
            sig65: observed.sig65.clone(),
        },
        Duration::from_secs(8),
    ));
    assert!(copied.is_err(), "a copied claim was paid: {copied:?}");
    let mut mallory_kp = xcr_sdk::pocket_keypair(&mallory_seed);
    let own_sig = sign_self_contained(
        &mut mallory_kp,
        held_payment_claim_digest(&xcr_cli::cli_chain(), &link.claim_id, &mallory).as_bytes(),
    );
    let own = receipt_result(rpc_call(
        node,
        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id: link.claim_id,
            actor: mallory,
            actor_pubkey: mallory_kp.public_key(),
            sig65: own_sig,
        },
        Duration::from_secs(8),
    ));
    assert!(own.is_err(), "a stranger's claim was paid: {own:?}");
    assert_eq!(pocket(mallory, node), None);
    assert_eq!(pocket(one_time, node), None);
    assert_eq!(
        held_payment_status(&made.record, &alice, node),
        HeldStatus::Waiting
    );
    // Alice cannot take it back early either.
    assert!(cash_link_take_back_with_seed(&alice_seed, &link.claim_id, node).is_err());

    // --- Carol claims with the PIN: her Pocket is created holding exactly 3 XCR. ---
    let got = cash_link_claim_with_seed(&carol_seed, &link, Some(" 4821 "), node).unwrap();
    assert_eq!(got.amount, xcr(3));
    assert_eq!(got.destination, carol);
    assert_eq!(got.one_time_address, one_time);
    assert_eq!(pocket(carol, node), Some(xcr(3)));
    // The one-time account was emptied: the held amount went on as 3 XCR plus the sweep's fee.
    assert_eq!(pocket(one_time, node), Some(Amount::ZERO));
    assert_eq!(
        held_payment_status(&made.record, &alice, node),
        HeldStatus::Claimed
    );
    assert_eq!(
        cash_link_state(&link, Some(Some("4821")), node).unwrap(),
        CashLinkState::Claimed
    );

    // --- Claiming again pays nobody twice. ---
    assert_eq!(
        cash_link_claim_with_seed(&carol_seed, &link, Some("4821"), node).unwrap(),
        got
    );
    assert_eq!(pocket(carol, node), Some(xcr(3)));
    assert_eq!(
        cash_link_claim_with_seed(&mallory_seed, &link, Some("4821"), node).unwrap_err(),
        CashLinkClaimError::AlreadyClaimed
    );
    assert_eq!(
        cash_link_claim_with_seed(&mallory_seed, &link, Some("0000"), node).unwrap_err(),
        CashLinkClaimError::AlreadyClaimed
    );
    assert_eq!(pocket(mallory, node), None);
    // The sweep can never be taken back by the one-time key, which Mallory can now derive.
    let sweep_reclaim = receipt_result(xcr_cli::cli_held_payment_claim_with_seed(
        one_time_seed.as_bytes(),
        &got.sweep_id.to_hex(),
        node,
    ));
    assert!(sweep_reclaim.is_err(), "{sweep_reclaim:?}");
    assert!(cash_link_take_back_with_seed(&alice_seed, &link.claim_id, node).is_err());

    // --- A link with no PIN, claimed into a wallet that already exists (Carol's). ---
    let open = cash_link_create_with_seed(
        &alice_seed,
        xcr(1),
        CashLinkTerms {
            pin: None,
            expiry_unix: now() + 3_600,
            host: "localhost:8080",
            kdf_rounds: 2,
        },
        node,
    )
    .unwrap();
    let open_link = read_cash_link(&open.url).unwrap();
    assert!(!open_link.pin_required);
    assert_eq!(
        cash_link_claim_with_seed(&carol_seed, &open_link, Some("4821"), node).unwrap_err(),
        CashLinkClaimError::Link(CashLinkError::PinNotExpected)
    );
    // The secret of one link does not open another link's payment.
    let mut crossed = open_link.clone();
    crossed.secret = link.secret;
    assert_eq!(
        cash_link_claim_with_seed(&mallory_seed, &crossed, None, node).unwrap_err(),
        CashLinkClaimError::NotThisPayment
    );
    let got = cash_link_claim_with_seed(&carol_seed, &open_link, None, node).unwrap();
    assert_eq!(got.amount, xcr(1));
    assert_eq!(pocket(carol, node), Some(xcr(4)));

    // --- A link nobody claims comes back to Alice by itself, but only after it expires. ---
    let expiry = now() + 3;
    let before = pocket(alice, node).unwrap();
    let lost = cash_link_create_with_seed(
        &alice_seed,
        xcr(2),
        CashLinkTerms {
            pin: Some("correct horse battery staple"),
            expiry_unix: expiry,
            host: "xcr-credits.com",
            kdf_rounds: 2,
        },
        node,
    )
    .unwrap();
    let view = |status| HeldPaymentView {
        record: lost.record.clone(),
        status,
    };
    let waiting = held_payment_status(&lost.record, &alice, node);
    assert_eq!(waiting, HeldStatus::Waiting);
    assert!(!cash_link_needs_take_back(&view(waiting), expiry - 1));
    let too_soon = cash_link_take_back_with_seed(&alice_seed, &lost.record.claim_id, node);
    assert!(
        too_soon.as_ref().is_err_and(|e| e.contains("not expired")),
        "{too_soon:?}"
    );
    // Nobody else can take it back for her.
    assert!(cash_link_take_back_with_seed(&mallory_seed, &lost.record.claim_id, node).is_err());
    // After the expiry the network gives it back by itself at the next seal: Alice does
    // nothing. Everything held comes back, the gift and the sweep fee that was set aside, so
    // only the fee of making the link was spent.
    wait_until(expiry + 1);
    let refunded_by = now() + 120;
    while held_payment_status(&lost.record, &alice, node) == HeldStatus::Waiting {
        assert!(now() < refunded_by, "the expired link was never refunded");
        std::thread::sleep(Duration::from_millis(250));
    }
    assert_eq!(
        pocket(alice, node).unwrap(),
        before.checked_sub(fee).unwrap()
    );
    let reclaimed = held_payment_status(&lost.record, &alice, node);
    assert_eq!(reclaimed, HeldStatus::Reclaimed);
    assert!(!cash_link_needs_take_back(&view(reclaimed), now()));
    assert!(cash_link_take_back_with_seed(&alice_seed, &lost.record.claim_id, node).is_err());
    // The link is dead for whoever still holds it, PIN or not.
    let lost_link = read_cash_link(&lost.text).unwrap();
    assert_eq!(
        cash_link_state(&lost_link, None, node).unwrap(),
        CashLinkState::TakenBack
    );
    assert_eq!(
        cash_link_claim_with_seed(
            &carol_seed,
            &lost_link,
            Some("correct horse battery staple"),
            node
        )
        .unwrap_err(),
        CashLinkClaimError::TakenBack
    );
    assert_eq!(pocket(carol, node), Some(xcr(4)));

    // --- A link whose payment this network never saw. ---
    let mut unknown = lost_link.clone();
    unknown.claim_id = xcr_types::Hash32::from_bytes([0xee; 32]);
    assert_eq!(
        cash_link_state(&unknown, None, node).unwrap(),
        CashLinkState::NotFound
    );
    assert_eq!(
        cash_link_claim_with_seed(
            &carol_seed,
            &unknown,
            Some("correct horse battery staple"),
            node
        )
        .unwrap_err(),
        CashLinkClaimError::NotFound
    );

    assert_eq!(
        cli_shutdown_daemon(node).unwrap(),
        NodeRpcResponse::AckShutdown
    );
    daemon.wait_clean_exit();
    let _ = fs::remove_dir_all(&dir);
}
