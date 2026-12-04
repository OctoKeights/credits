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

//! Family Pockets and guardian key rotation end to end on a real daemon process. Each test
//! drives the same `xcr_cli::family` and `xcr_cli::guardian` code Credits Desktop and Credits
//! Mobile call, with one data folder per device.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::family::{FamilyAction, FamilyView};
use xcr_cli::guardian::{GuardianAction, GuardianStatus, GuardianView, authorize_vault_recovery};
use xcr_cli::payments::{KeyStatus, PaymentsCtx};
use xcr_cli::{cli_get_balance, cli_init_wallet, cli_shutdown_daemon};
use xcr_net::{GuardianRegistrationWire, NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::guardian_keys::{
    DeviceGuardianKey, GUARDIAN_ROTATION_DELAY_SECS, guardian_register_digest,
    verify_guardian_authorization,
};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_FAMILY_GUARDIAN_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = cli_shutdown_daemon(self.addr);
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Runs the daemon when this test binary was started as the child for a test.
fn child_daemon() -> bool {
    match env::var(CHILD_DAEMON_ENV) {
        Ok(dir) => {
            run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
            true
        }
        Err(_) => false,
    }
}

fn spawn_daemon(test_name: &str, data_dir: &Path) -> DaemonGuard {
    // The client side of this test signs for the devnet the daemon runs.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("--exact")
        .arg(test_name)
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
        assert!(
            reader.read_line(&mut line).unwrap() > 0,
            "daemon exited early"
        );
        if let Some(rest) = line.trim().strip_prefix("READY bind=") {
            guard.addr = rest.split_whitespace().next().unwrap().parse().unwrap();
            guard._stdout = Some(reader);
            return guard;
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "xcr_family_guardian_daemon_{tag}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn balance(wallet: &Path, node: SocketAddr) -> Amount {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance,
        other => panic!("{other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex(a: &Address) -> String {
    xcr_types::Hash32(a.0).to_hex()
}

fn ctx(seed: [u8; 32], node: SocketAddr, dir: &Path, now_unix: u64) -> PaymentsCtx<'_> {
    PaymentsCtx {
        seed: Some(seed),
        node,
        dir,
        network: "practice",
        now_unix,
    }
}

#[test]
fn family_pocket_set_up_spend_change_ask_and_end() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("family");
    let d = spawn_daemon("family_pocket_set_up_spend_change_ask_and_end", &dir);
    let node = d.addr;
    let (parent_seed, child_seed) = ([0xF1; 32], [0xF2; 32]);
    let (parent_w, child_w, shop_w) = (
        dir.join("parent.wallet"),
        dir.join("child.wallet"),
        dir.join("shop.wallet"),
    );
    let (parent, _) = cli_init_wallet(&WalletFile::new(&parent_w), parent_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let parent_seed = xcr_cli::cli_keys_seed(&parent_seed);
    cli_init_wallet(&WalletFile::new(&child_w), child_seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let child_seed = xcr_cli::cli_keys_seed(&child_seed);
    let (shop, _) = cli_init_wallet(&WalletFile::new(&shop_w), [0xF3; 32], node).unwrap();
    let (parent_dir, child_dir) = (dir.join("parent-phone"), dir.join("child-phone"));
    let t = now();
    let p = ctx(parent_seed, node, &parent_dir, t);
    let c = ctx(child_seed, node, &child_dir, t);
    let (mut pv, mut cv) = (FamilyView::default(), FamilyView::default());
    let parent_start = balance(&parent_w, node);
    let shop_start = balance(&shop_w, node);

    // The child's phone makes a join code; the parent opens it and sees the same fingerprint.
    xcr_cli::family::run(
        FamilyAction::MakeJoinCode {
            name: "Maya".into(),
        },
        &c,
        &mut cv,
    )
    .unwrap();
    let join = cv.join_code.clone().unwrap();
    xcr_cli::family::run(
        FamilyAction::OpenJoinCode {
            code: join.code.clone(),
        },
        &p,
        &mut pv,
    )
    .unwrap();
    let opened = pv.opened_join.clone().unwrap();
    assert_eq!(opened.name, "Maya");
    assert_eq!(opened.fingerprint, join.fingerprint);

    // Set up: 5 XCR for a week. The child adds the pocket.
    xcr_cli::family::run(
        FamilyAction::SetUp {
            code: join.code,
            name: String::new(),
            cap: xcr(5),
            valid_for_secs: 7 * 86_400,
        },
        &p,
        &mut pv,
    )
    .unwrap();
    let (name, code) = pv.new_pocket.clone().unwrap();
    assert_eq!(name, "Maya");
    assert_eq!(pv.children.len(), 1);
    xcr_cli::family::run(FamilyAction::ImportPocket { code }, &c, &mut cv).unwrap();
    let mine = cv.my_pocket.clone().unwrap();
    assert_eq!((mine.cap, mine.other), (xcr(5), parent));

    // The child pays the shop with its own key; the money comes from the parent's wallet.
    xcr_cli::family::run(
        FamilyAction::Pay {
            to: hex(&shop),
            amount: xcr(2),
        },
        &c,
        &mut cv,
    )
    .unwrap();
    assert_eq!(balance(&shop_w, node), shop_start.saturating_add(xcr(2)));
    assert_eq!(
        balance(&parent_w, node),
        parent_start
            .checked_sub(xcr(2).saturating_add(fee()))
            .unwrap()
    );
    // More than is left is refused.
    let over = xcr_cli::family::run(
        FamilyAction::Pay {
            to: hex(&shop),
            amount: xcr(4),
        },
        &c,
        &mut cv,
    );
    assert!(over.is_err(), "{over:?}");

    // The parent sees what was spent, and where.
    xcr_cli::family::run(FamilyAction::Refresh, &p, &mut pv).unwrap();
    let kid = pv.children[0].clone();
    assert_eq!(kid.spent, Some(xcr(2).saturating_add(fee())));
    assert_eq!(kid.recent.len(), 1);
    assert_eq!((kid.recent[0].to, kid.recent[0].amount), (shop, xcr(2)));

    // The parent raises the cap; the child keeps the same key and can now pay 4.
    xcr_cli::family::run(
        FamilyAction::Change {
            session_id: kid.session_id,
            cap: xcr(10),
            expiry_unix: kid.expiry_unix,
        },
        &p,
        &mut pv,
    )
    .unwrap();
    assert_eq!(pv.children[0].cap, xcr(10));
    xcr_cli::family::run(
        FamilyAction::Pay {
            to: hex(&shop),
            amount: xcr(4),
        },
        &c,
        &mut cv,
    )
    .unwrap();
    assert_eq!(cv.my_pocket.as_ref().unwrap().cap, xcr(10));

    // Something bigger: the child asks, the parent approves and pays it from their wallet.
    xcr_cli::family::run(
        FamilyAction::MakeAsk {
            to: hex(&shop),
            amount: xcr(3),
            note: "Football boots".into(),
        },
        &c,
        &mut cv,
    )
    .unwrap();
    let ask = cv.ask_code.clone();
    xcr_cli::family::run(FamilyAction::OpenAsk { code: ask.clone() }, &p, &mut pv).unwrap();
    let opened = pv.opened_ask.clone().unwrap();
    assert_eq!(
        (
            opened.child_name.as_str(),
            opened.amount,
            opened.note.as_str()
        ),
        ("Maya", xcr(3), "Football boots")
    );
    assert!(!opened.already_paid);
    let shop_before = balance(&shop_w, node);
    // A request can't outlive its pocket: found again after the pocket's end date, it is
    // refused, and nothing is paid or marked as paid.
    let much_later = ctx(parent_seed, node, &parent_dir, t + 400 * 86_400);
    let stale = xcr_cli::family::run(
        FamilyAction::ApproveAsk { code: ask.clone() },
        &much_later,
        &mut pv,
    );
    assert!(
        stale.as_ref().is_err_and(|e| e.contains("has ended")),
        "{stale:?}"
    );
    assert_eq!(balance(&shop_w, node), shop_before);
    xcr_cli::family::run(FamilyAction::ApproveAsk { code: ask.clone() }, &p, &mut pv).unwrap();
    assert_eq!(balance(&shop_w, node), shop_before.saturating_add(xcr(3)));
    // Never paid twice.
    assert!(xcr_cli::family::run(FamilyAction::ApproveAsk { code: ask }, &p, &mut pv).is_err());

    // Ended: the child can't spend any more.
    xcr_cli::family::run(
        FamilyAction::End {
            session_id: kid.session_id,
        },
        &p,
        &mut pv,
    )
    .unwrap();
    assert_eq!(pv.children[0].status(now()), KeyStatus::Revoked);
    let after = xcr_cli::family::run(
        FamilyAction::Pay {
            to: hex(&shop),
            amount: Amount::from_bits(1),
        },
        &c,
        &mut cv,
    );
    assert!(after.is_err(), "{after:?}");

    // A request from a pocket the parent has ended can't be approved any more, whether it was
    // signed before the pocket ended or after: ending a pocket ends everything it can ask for.
    xcr_cli::family::run(
        FamilyAction::MakeAsk {
            to: hex(&shop),
            amount: xcr(2),
            note: "One more thing".into(),
        },
        &c,
        &mut cv,
    )
    .unwrap();
    let late = cv.ask_code.clone();
    xcr_cli::family::run(FamilyAction::OpenAsk { code: late.clone() }, &p, &mut pv).unwrap();
    let shop_before = balance(&shop_w, node);
    let parent_before = balance(&parent_w, node);
    let refused = xcr_cli::family::run(FamilyAction::ApproveAsk { code: late }, &p, &mut pv);
    assert!(
        refused.as_ref().is_err_and(|e| e.contains("ended")),
        "{refused:?}"
    );
    assert_eq!(balance(&shop_w, node), shop_before);
    assert_eq!(balance(&parent_w, node), parent_before);
}

#[test]
fn restored_wallet_registers_a_fresh_guardian_key_and_signs_again() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("guardian");
    let d = spawn_daemon(
        "restored_wallet_registers_a_fresh_guardian_key_and_signs_again",
        &dir,
    );
    let node = d.addr;
    let seed = [0xC4; 32];
    let (owner, _) = cli_init_wallet(&WalletFile::new(dir.join("w.wallet")), seed, node).unwrap();
    // The keys come from the wallet's seed on the network the CLI runs for.
    let seed = xcr_cli::cli_keys_seed(&seed);
    let (laptop, restored) = (dir.join("laptop"), dir.join("restored-phone"));
    let t = now();

    // The laptop registers the account's first guardian key: in force at once.
    let mut lv = GuardianView::default();
    xcr_cli::guardian::run(
        GuardianAction::Refresh,
        &ctx(seed, node, &laptop, t),
        &mut lv,
    )
    .unwrap();
    assert_eq!(lv.status, GuardianStatus::NoneRegistered);
    xcr_cli::guardian::run(
        GuardianAction::RegisterFresh,
        &ctx(seed, node, &laptop, t),
        &mut lv,
    )
    .unwrap();
    assert!(matches!(
        lv.status,
        GuardianStatus::Ready {
            generation: 1,
            signatures_left: 1_024
        }
    ));
    let sig = authorize_vault_recovery(&ctx(seed, node, &laptop, t), b"recover vault #1").unwrap();
    let record = lv.record.unwrap();
    assert!(verify_guardian_authorization(
        &record,
        t,
        b"recover vault #1",
        &sig
    ));

    // The same 24 words restored on a phone: no counter, so it refuses to sign with the
    // laptop's key rather than risk reusing a one-time key.
    let mut rv = GuardianView::default();
    let phone = ctx(seed, node, &restored, t);
    xcr_cli::guardian::run(GuardianAction::Refresh, &phone, &mut rv).unwrap();
    assert_eq!(rv.status, GuardianStatus::NotOnThisDevice { generation: 1 });
    assert!(authorize_vault_recovery(&phone, b"recover vault #2").is_err());

    // Someone holding only the laptop's guardian key can't register a replacement.
    let thief = DeviceGuardianKey::create(&[0x66; 32], &owner, 2);
    let start = t + GUARDIAN_ROTATION_DELAY_SECS;
    let tx_id = guardian_register_digest(&xcr_cli::cli_chain(), &owner, 2, &thief.root, start);
    let forged_sig =
        authorize_vault_recovery(&ctx(seed, node, &laptop, t), tx_id.as_bytes()).unwrap();
    let forged = rpc_call(
        node,
        &NodeRpcRequest::RegisterGuardianKey(GuardianRegistrationWire {
            tx_id,
            owner,
            owner_pubkey: thief.public_key(),
            generation: 2,
            new_root: thief.root,
            active_from_unix: start,
            sig: forged_sig.to_bytes(),
        }),
        std::time::Duration::from_secs(8),
    )
    .unwrap();
    assert!(
        matches!(
            forged,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ),
        "{forged:?}"
    );

    // The phone registers a fresh key with the account key. It waits a day; the laptop sees a
    // key it didn't make waiting, and its own key still signs meanwhile.
    xcr_cli::guardian::run(GuardianAction::RegisterFresh, &phone, &mut rv).unwrap();
    let GuardianStatus::WaitingForThisDevice {
        generation: 2,
        active_from_unix,
    } = rv.status
    else {
        panic!("{:?}", rv.status)
    };
    assert!(active_from_unix.abs_diff(start) < 60);
    xcr_cli::guardian::run(
        GuardianAction::Refresh,
        &ctx(seed, node, &laptop, t),
        &mut lv,
    )
    .unwrap();
    assert!(matches!(
        lv.status,
        GuardianStatus::WaitingFromElsewhere { generation: 2, .. }
    ));
    let record = rv.record.unwrap();
    let old = authorize_vault_recovery(&ctx(seed, node, &laptop, t), b"recover vault #3").unwrap();
    assert!(verify_guardian_authorization(
        &record,
        t,
        b"recover vault #3",
        &old
    ));

    // A day later the phone's key is in force and signs; the laptop's no longer counts.
    let later = active_from_unix + 1;
    let phone_later = ctx(seed, node, &restored, later);
    xcr_cli::guardian::run(GuardianAction::Refresh, &phone_later, &mut rv).unwrap();
    assert!(matches!(
        rv.status,
        GuardianStatus::Ready { generation: 2, .. }
    ));
    let new = authorize_vault_recovery(&phone_later, b"recover vault #4").unwrap();
    assert!(verify_guardian_authorization(
        &record,
        later,
        b"recover vault #4",
        &new
    ));
    assert!(!verify_guardian_authorization(
        &record,
        later,
        b"recover vault #3",
        &old
    ));
}
