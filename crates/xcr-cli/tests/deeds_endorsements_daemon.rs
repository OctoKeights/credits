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

//! Deeds, endorsements and the deposit filter on a real daemon process, through the same
//! wallet functions Credits Desktop and Credits Mobile call. Restarts the daemon to check the
//! state survives a replay of its log.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::deeds_and_endorsements::{
    issue_deed_with_seed, list_deeds_and_endorsements, lookup_deed_or_endorsement,
    send_deed_with_seed,
};
use xcr_cli::deposit_filter::get_deposit_filter;
use xcr_cli::ownership_panel::{
    LookupResult, OwnershipCommand, OwnershipCtx, OwnershipSnapshot, run,
};
use xcr_cli::{
    SafeSendError, SafeSendOutcome, cli_free_transfer_with_seed, cli_get_balance, cli_init_wallet,
    cli_register_handle_with_seed, cli_send_to_recipient_with_seed, cli_shutdown_daemon,
};
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_sdk::{EndorsementProof, EndorsementVerdict, Recipient};
use xcr_types::{Address, Amount, DEPOSIT_FILTER_BELOW_MINIMUM, Hash32, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_DEEDS_DAEMON_DATADIR";
const ALICE_WALLET: [u8; 32] = [0xA7; 32];
const BOB_WALLET: [u8; 32] = [0xB7; 32];
const CAROL_WALLET: [u8; 32] = [0xC7; 32];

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
        .arg("deeds_endorsements_and_deposit_filter_on_a_real_daemon")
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

fn addr(seed: &[u8; 32]) -> Address {
    xcr_sdk::pocket_keypair(seed).address()
}

fn hex(a: Address) -> String {
    xcr_types::hex_encode(a.as_bytes())
}

/// The receipt's message if accepted; panics otherwise.
fn accepted(resp: NodeRpcResponse) -> (Hash32, String) {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        } => (contract_id, message),
        other => panic!("expected an accepted receipt, got {other:?}"),
    }
}

/// The receipt's message if refused; panics otherwise.
fn refused(resp: NodeRpcResponse) -> String {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn salt(n: u8) -> [u8; 16] {
    [n; 16]
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn balance(wallet: &Path, node: SocketAddr) -> u64 {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, .. } => balance.bits(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn deeds_endorsements_and_deposit_filter_on_a_real_daemon() {
    if let Ok(dir) = env::var(CHILD_DAEMON_ENV) {
        run_node_daemon("127.0.0.1:0".parse().unwrap(), Path::new(&dir)).unwrap();
        return;
    }
    let mut dir = env::temp_dir();
    dir.push(format!("xcr_deeds_daemon_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    // Each wallet signs with its keys on the network the CLI runs for: the daemon's devnet.
    xcr_cli::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
    let alice_keys = xcr_cli::cli_keys_seed(&ALICE_WALLET);
    let bob_keys = xcr_cli::cli_keys_seed(&BOB_WALLET);
    let carol_keys = xcr_cli::cli_keys_seed(&CAROL_WALLET);
    let (alice, bob) = (addr(&alice_keys), addr(&bob_keys));

    let deed_id;
    let endorsement_id;
    {
        let d = spawn_daemon(&dir);
        let node = d.addr;
        cli_init_wallet(
            &WalletFile::new(dir.join("alice.wallet")),
            ALICE_WALLET,
            node,
        )
        .unwrap();
        cli_init_wallet(&WalletFile::new(dir.join("bob.wallet")), BOB_WALLET, node).unwrap();

        // Alice issues a ticket to herself, then sends it to Bob.
        let (id, msg) = accepted(
            issue_deed_with_seed(
                &alice_keys,
                &hex(alice),
                "EXPO-2027",
                "Row A, Seat 12",
                "Expo 2027, 3 March, Row A Seat 12",
                salt(1),
                node,
            )
            .unwrap(),
        );
        assert!(msg.contains("Row A, Seat 12"), "{msg}");
        deed_id = id;
        let (found, _) = lookup_deed_or_endorsement(deed_id, node).unwrap();
        let found = found.expect("issued deed is found by id");
        assert_eq!((found.issuer, found.holder), (alice, alice));
        assert!(found.content_matches("Expo 2027, 3 March, Row A Seat 12"));
        assert!(!found.content_matches("Expo 2027, 3 March, Row B Seat 1"));

        accepted(send_deed_with_seed(&alice_keys, deed_id, &hex(bob), salt(2), node).unwrap());
        // Alice no longer holds it, so she can't send it again.
        let why =
            refused(send_deed_with_seed(&alice_keys, deed_id, &hex(alice), salt(3), node).unwrap());
        assert!(why.contains("invalid deed transfer"), "{why}");

        let (bobs, _) = list_deeds_and_endorsements(Some(bob), node).unwrap();
        assert_eq!(bobs.iter().map(|d| d.id).collect::<Vec<_>>(), [deed_id]);
        let (alices, _) = list_deeds_and_endorsements(Some(alice), node).unwrap();
        assert!(alices.is_empty());
        // An unknown id finds nothing.
        let (none, none_e) = lookup_deed_or_endorsement(Hash32::from_bytes([9; 32]), node).unwrap();
        assert!(none.is_none() && none_e.is_none());

        // The apps' path: Bob's panel loads the deed, notes its arrival in his journal, and he
        // sends it back to Alice from the review's command.
        let bob_journal = dir.join("bob-deeds.dat");
        let ctx = |needs_load| OwnershipCtx {
            seed: &bob_keys,
            journal: &bob_journal,
            node,
            now_unix: 1_800_000_000,
            needs_load,
        };
        let mut panel = OwnershipSnapshot::<u8>::default();
        let u = run(OwnershipCommand::Refresh, &ctx(true));
        assert_eq!(u.toast, None);
        panel.apply(u, 1);
        assert!(panel.is_loaded_for(&1));
        assert_eq!(panel.holdings.deeds.len(), 1);
        let u = run(
            OwnershipCommand::SendDeed {
                deed_id,
                title: "Row A, Seat 12".into(),
                recipient: hex(alice),
            },
            &ctx(false),
        );
        assert!(u.toast.as_ref().is_some_and(|(_, ok)| *ok), "{u:?}");
        panel.apply(u, 1);
        assert!(panel.holdings.deeds.is_empty(), "sent deed still listed");
        let u = run(
            OwnershipCommand::Lookup {
                id_text: deed_id.to_hex(),
            },
            &ctx(false),
        );
        let Some(Some(LookupResult::Deed { deed, history })) = u.lookup else {
            panic!("lookup found no deed: {u:?}");
        };
        assert_eq!(deed.holder, alice);
        let kinds: Vec<_> = history.iter().map(|(_, s)| s.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "It came to you: arrived in your wallet",
                &*format!("You sent it: to {}", hex(alice))
            ]
        );
        // Bob no longer holds it: his send is refused with the node's reason.
        let u = run(
            OwnershipCommand::SendDeed {
                deed_id,
                title: "Row A, Seat 12".into(),
                recipient: hex(alice),
            },
            &ctx(false),
        );
        assert!(
            u.toast
                .as_ref()
                .is_some_and(|(m, ok)| !ok && m.contains("invalid deed transfer"))
        );
        // Back to Bob for the restart check below.
        accepted(send_deed_with_seed(&alice_keys, deed_id, &hex(bob), salt(4), node).unwrap());

        // Endorsements, through the apps' path: Alice endorses Bob and gets the proof.
        let alice_journal = dir.join("alice-deeds.dat");
        let alice_ctx = OwnershipCtx {
            seed: &alice_keys,
            journal: &alice_journal,
            node,
            now_unix: 1_800_000_000,
            needs_load: false,
        };
        let u = run(
            OwnershipCommand::IssueEndorsement {
                subject: hex(bob),
                schema: "AUDIT-PASS".into(),
                claim: "Passed the 2026 safety audit".into(),
                valid_days: 365,
            },
            &alice_ctx,
        );
        assert!(u.toast.as_ref().is_some_and(|(_, ok)| *ok), "{u:?}");
        let proof = u.new_proof.clone().expect("a proof to give Bob");
        let issued = &u.holdings.as_ref().unwrap().issued;
        assert_eq!(issued.len(), 1);
        assert_eq!(issued[0].1.as_deref(), Some(proof.as_str()), "proof kept");
        endorsement_id = issued[0].0.id;
        assert_eq!(issued[0].0.expiry_unix, 1_800_000_000 + 365 * 86_400);

        // Bob sees it about him; anyone can check the proof.
        let u = run(OwnershipCommand::Refresh, &ctx(false));
        let about = &u.holdings.as_ref().unwrap().about_me;
        assert_eq!(
            about.iter().map(|e| e.id).collect::<Vec<_>>(),
            [endorsement_id]
        );
        let check = |text: &str| {
            run(
                OwnershipCommand::CheckProof {
                    proof_text: text.into(),
                },
                &ctx(false),
            )
            .proof_check
            .expect("checked")
        };
        let ok = check(&proof).expect("proof checks");
        assert_eq!(ok.verdict, EndorsementVerdict::Valid);
        assert_eq!(ok.claim, "Passed the 2026 safety audit");
        assert_eq!(
            (ok.endorsement.endorser, ok.endorsement.subject),
            (alice, bob)
        );
        // A proof with a different claim doesn't match what Alice signed.
        let mut forged = EndorsementProof::parse(&proof).unwrap();
        forged.claim = "Passed every audit ever".into();
        assert_eq!(
            check(&forged.to_text()).unwrap().verdict,
            EndorsementVerdict::ClaimMismatch
        );
        assert!(check("not a proof").is_err());

        // Only Alice can revoke it; then the proof shows it withdrawn.
        let u = run(
            OwnershipCommand::RevokeEndorsement { id: endorsement_id },
            &ctx(false),
        );
        assert!(
            u.toast.as_ref().is_some_and(|(_, ok)| !ok),
            "Bob revoked Alice's"
        );
        let u = run(
            OwnershipCommand::RevokeEndorsement { id: endorsement_id },
            &alice_ctx,
        );
        assert!(u.toast.as_ref().is_some_and(|(_, ok)| *ok), "{u:?}");
        assert_eq!(check(&proof).unwrap().verdict, EndorsementVerdict::Revoked);

        // Deposit filter: Bob refuses anything under 1 XCR, from the apps' settings.
        let one = Amount::from_credits(1).unwrap();
        let dust = Amount::from_chips(1).unwrap();
        let u = run(
            OwnershipCommand::SetDepositFilter {
                min_deposit: one,
                only_approved: false,
                allowlist: Vec::new(),
            },
            &ctx(false),
        );
        assert!(u.toast.as_ref().is_some_and(|(_, ok)| *ok), "{u:?}");
        let f = u.deposit_filter.expect("filter read back");
        assert!(f.active && !f.only_approved && f.min_deposit == one);
        assert_eq!(get_deposit_filter(bob, node).unwrap(), f);

        // The node refuses dust on a public transfer, with a reason wallets recognise.
        let refused_msg = refused(
            cli_free_transfer_with_seed(&alice_keys, &hex(bob), dust, now(), node).unwrap(),
        );
        assert!(
            refused_msg.ends_with(DEPOSIT_FILTER_BELOW_MINIMUM),
            "{refused_msg}"
        );
        // The wallet's send says so plainly, and never routes around it with a private payment.
        let alice_before = balance(&dir.join("alice.wallet"), node);
        let pay = |to: Recipient, amount| {
            cli_send_to_recipient_with_seed(&alice_keys, &to, amount, fee(), "", now(), node)
        };
        match pay(Recipient::Pocket(hex(bob)), dust) {
            Err(SafeSendError::Rejected(m)) => {
                assert!(m.contains("doesn't accept payments under 1"), "{m}");
                assert!(m.contains("Nothing was sent"), "{m}");
            }
            other => panic!("dust to Bob's address went through: {other:?}"),
        }
        let (bob_handle, _) = cli_register_handle_with_seed(&bob_keys, "bobfilter", node).unwrap();
        match pay(Recipient::Handle(bob_handle.clone()), dust) {
            Err(SafeSendError::Rejected(m)) => assert!(m.contains("deposit filter"), "{m}"),
            other => panic!("dust to Bob's handle went through: {other:?}"),
        }
        assert_eq!(
            balance(&dir.join("alice.wallet"), node),
            alice_before,
            "a refused payment cost something"
        );
        // At or above the minimum is fine.
        assert!(matches!(
            pay(Recipient::Pocket(hex(bob)), one),
            Ok(SafeSendOutcome::FreeTransfer { .. })
        ));

        // Only approved senders: Alice isn't approved until Bob adds her.
        let carol = addr(&carol_keys);
        cli_init_wallet(
            &WalletFile::new(dir.join("carol.wallet")),
            CAROL_WALLET,
            node,
        )
        .unwrap();
        let only = |allow: Vec<String>| {
            run(
                OwnershipCommand::SetDepositFilter {
                    min_deposit: Amount::ZERO,
                    only_approved: true,
                    allowlist: allow,
                },
                &ctx(false),
            )
        };
        assert!(only(vec![hex(carol)]).toast.is_some_and(|(_, ok)| ok));
        match pay(Recipient::Pocket(hex(bob)), one) {
            Err(SafeSendError::Rejected(m)) => assert!(
                m.contains("only accepts payments from senders they've approved"),
                "{m}"
            ),
            other => panic!("unapproved sender got through: {other:?}"),
        }
        assert!(
            only(vec![hex(carol), hex(alice)])
                .toast
                .is_some_and(|(_, ok)| ok)
        );
        assert!(
            pay(Recipient::Pocket(hex(bob)), dust).is_ok(),
            "approved sender refused"
        );

        // Turning it off accepts anything again.
        let u = run(OwnershipCommand::ClearDepositFilter, &ctx(false));
        assert!(!u.deposit_filter.expect("filter read back").active);
        assert!(pay(Recipient::Pocket(hex(bob)), dust).is_ok());
        // Set once more, to check it survives a restart.
        let u = run(
            OwnershipCommand::SetDepositFilter {
                min_deposit: one,
                only_approved: false,
                allowlist: vec![bob_handle.clone()],
            },
            &ctx(false),
        );
        assert!(u.toast.is_some_and(|(_, ok)| ok));

        cli_shutdown_daemon(node).unwrap();
        d.wait_clean_exit();
    }

    // After a restart the log replays to the same holders.
    {
        let d = spawn_daemon(&dir);
        let node = d.addr;
        let (found, _) = lookup_deed_or_endorsement(deed_id, node).unwrap();
        assert_eq!(found.expect("deed survives a restart").holder, bob);
        let (_, e) = lookup_deed_or_endorsement(endorsement_id, node).unwrap();
        assert!(e.expect("endorsement survives a restart").revoked);
        let f = get_deposit_filter(bob, node).unwrap();
        assert!(f.active && f.min_deposit == Amount::from_credits(1).unwrap());
        assert_eq!(f.allowlist, [bob], "handle resolved to Bob's address");
        cli_shutdown_daemon(node).unwrap();
        d.wait_clean_exit();
    }
    let _ = fs::remove_dir_all(&dir);
}
