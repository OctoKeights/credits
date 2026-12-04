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

//! Air-gapped cold signing end to end on a real daemon process: a watch-only wallet prepares a
//! transfer, an offline wallet signs it with its hybrid key, the reply crosses the gap as QR
//! parts, and the node finalizes it. The daemon is a local devnet node, which still registers
//! Schnorr-only accounts, so these tests also show that the cold-signing commands refuse such
//! accounts and signatures by themselves, whatever the network allows.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::WalletFile;
use xcr_cli::{
    ColdTransferBundle, cli_cold_broadcast, cli_cold_claim_broadcast, cli_cold_claim_prepare,
    cli_cold_prepare, cli_cold_review, cli_cold_sign_offline, cli_export_view_key,
    cli_export_watch_pubkey_hex, cli_get_balance, cli_init_wallet, cli_keys_seed,
    cli_send_bulletproof_payment_with_memo, cli_shutdown_daemon, cli_stealth_address,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::{
    ColdSignRequest, ColdTransferRequest, RECIPIENT_NOT_CHECKED, SignedColdTransfer, hex_encode,
    legacy_pocket_keypair,
};
use xcr_types::Amount;

const CHILD_DAEMON_ENV: &str = "XCR_TEST_COLD_SIGN_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = cli_shutdown_daemon(self.addr);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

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
    let dir = env::temp_dir().join(format!("xcr_cold_sign_daemon_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn pocket(wallet: &Path, node: SocketAddr) -> (Amount, u64) {
    match cli_get_balance(&WalletFile::new(wallet), node).unwrap().1 {
        NodeRpcResponse::PocketInfo { balance, nonce, .. } => (balance, nonce),
        other => panic!("{other:?}"),
    }
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn fee() -> Amount {
    Amount::from_bits(500)
}

fn accepted(resp: &NodeRpcResponse) -> bool {
    matches!(resp, NodeRpcResponse::FastPayReceipt { accepted: true, .. })
}

fn refusal(result: std::io::Result<NodeRpcResponse>) -> String {
    match result {
        Err(e) => e.to_string(),
        Ok(resp) => panic!("the reply should have been refused before any broadcast: {resp:?}"),
    }
}

#[test]
fn cold_signed_transfers_cross_the_air_gap_as_qr_parts_and_finalize() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("roundtrip");
    let d = spawn_daemon(
        "cold_signed_transfers_cross_the_air_gap_as_qr_parts_and_finalize",
        &dir,
    );
    let node = d.addr;
    let cold_w = dir.join("cold.wallet");
    let shop_w = dir.join("shop.wallet");
    let bundle = dir.join("cold_tx.bundle");
    cli_init_wallet(&WalletFile::new(&cold_w), [0xC0; 32], node).unwrap();
    cli_init_wallet(&WalletFile::new(&shop_w), [0x5B; 32], node).unwrap();
    let (_, shop_stealth) = cli_stealth_address(&WalletFile::new(&shop_w)).unwrap();
    let (cold_addr, watch_key) = cli_export_watch_pubkey_hex(&WalletFile::new(&cold_w)).unwrap();
    let (start, nonce) = pocket(&WalletFile::new(&cold_w), node);
    assert_eq!(nonce, 0);

    // 1. Watch-only: prepare. The request names the recipient, as three QR codes.
    let (unsigned_uri, request_qr) = cli_cold_prepare(
        &watch_key,
        &shop_stealth,
        xcr(3),
        fee(),
        "cold one",
        [0x11; 32],
        &bundle,
        node,
    )
    .unwrap();
    assert!(unsigned_uri.starts_with("xcrunsigned2_"));
    assert!(request_qr.contains("QR code 3 of 3"));
    let prepared = ColdTransferBundle::load(&bundle).unwrap();
    assert_eq!(prepared.request_uri(), unsigned_uri);
    let request_parts = prepared.request_qr_parts();
    assert_eq!(request_parts.len(), 3);

    // 2. Air-gapped: review, then sign. The device works out who the payment goes to; the
    //    reply is a hybrid signature, shown as nine QR codes.
    let review = cli_cold_review(&WalletFile::new(&cold_w), &request_parts.join("\n")).unwrap();
    assert!(review.recipient_checked());
    assert_eq!(review.memo.as_deref(), Some("cold one"));
    let shop_code = xcr_crypto::StealthMetaAddress::from_uri(&shop_stealth)
        .unwrap()
        .short_code();
    assert!(
        review.lines()[0].contains(&shop_code),
        "{:?}",
        review.lines()
    );
    // A request changed on its way to the offline device is refused: here it names the shop
    // but would pay someone else, as a compromised online device would make it.
    let ColdSignRequest::Transfer(mut changed) = prepared.request.clone() else {
        panic!("cold-prepare makes checked requests");
    };
    changed.recipient = xcr_crypto::StealthKeypair::from_seed(&[0x6D; 32]).meta_address();
    let err = cli_cold_sign_offline(&WalletFile::new(&cold_w), &changed.to_uri()).unwrap_err();
    assert!(
        err.to_string().contains("does not pay the recipient"),
        "{err}"
    );
    let mut more = ColdTransferRequest::from_uri(&unsigned_uri).unwrap();
    more.transfer.amount = xcr(30);
    let err = cli_cold_sign_offline(&WalletFile::new(&cold_w), &more.to_uri()).unwrap_err();
    assert!(err.to_string().contains("value commitment"), "{err}");

    let out = cli_cold_sign_offline(&WalletFile::new(&cold_w), &request_parts.join(", ")).unwrap();
    assert_eq!(out.unsigned().unwrap().from, cold_addr);
    assert!(out.review.recipient_checked());
    assert!(out.reply.starts_with("xcrsigned2_"));
    assert_eq!(out.qr_parts.len(), SignedColdTransfer::SINGLE_KEY_QR_PARTS);
    assert!(
        out.qr_parts
            .iter()
            .all(|(part, qr)| part.starts_with("xcrpart1_") && !qr.is_empty())
    );
    let signed = SignedColdTransfer::from_uri(&out.reply).unwrap();
    assert_eq!(
        signed.signature().to_bytes().len(),
        xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES
    );
    let parts: Vec<&str> = out.qr_parts.iter().map(|(p, _)| p.as_str()).collect();

    // 3. Watch-only: replies that must not go out, each refused before anything is sent.
    // Some parts missing.
    let err = refusal(cli_cold_broadcast(&bundle, &parts[1..].join(" "), node));
    assert!(err.contains("incomplete: 8 of 9"), "{err}");
    // The same signature in the retired `xcrsigned1_` format.
    let mut raw = signed.tx_id().as_bytes().to_vec();
    raw.extend_from_slice(&signed.signature().to_bytes());
    let retired = format!("xcrsigned1_{}", hex_encode(&raw));
    let err = refusal(cli_cold_broadcast(&bundle, &retired, node));
    assert!(err.contains("no longer accepted"), "{err}");
    // A reply this wallet made for a different transfer (an old-style request, which still
    // signs, with the recipient not checked).
    let mut other = out.unsigned().unwrap().clone();
    other.amount = xcr(19);
    let other_reply = cli_cold_sign_offline(&WalletFile::new(&cold_w), &other.to_uri()).unwrap();
    assert_eq!(other_reply.review.warning(), Some(RECIPIENT_NOT_CHECKED));
    let err = refusal(cli_cold_broadcast(&bundle, &other_reply.reply, node));
    assert!(err.contains("different transfer"), "{err}");
    let other_parts: Vec<&str> = other_reply
        .qr_parts
        .iter()
        .map(|(p, _)| p.as_str())
        .collect();
    let err = refusal(cli_cold_broadcast(&bundle, &other_parts.join("\n"), node));
    assert!(err.contains("different transfer"), "{err}");
    // One of its parts among this reply's parts.
    let mut mixed = parts.clone();
    mixed[4] = other_parts[4];
    assert!(cli_cold_broadcast(&bundle, &mixed.join(" "), node).is_err());
    assert_eq!(pocket(&WalletFile::new(&cold_w), node), (start, 0));

    // 4. The real reply, parts out of order, with repeats, separated by commas and new lines.
    let mut shuffled: Vec<&str> = parts.iter().rev().copied().collect();
    shuffled.insert(3, parts[7]);
    shuffled.push(parts[0]);
    let resp = cli_cold_broadcast(&bundle, &shuffled.join(",\n"), node).unwrap();
    assert!(accepted(&resp), "{resp:?}");
    let after_first = start
        .checked_sub(xcr(3))
        .unwrap()
        .checked_sub(fee())
        .unwrap();
    assert_eq!(pocket(&WalletFile::new(&cold_w), node), (after_first, 1));

    // 5. A second transfer, when the account's key bundle is already on chain, pasted whole.
    let (unsigned_uri, _) = cli_cold_prepare(
        &watch_key,
        &shop_stealth,
        xcr(2),
        fee(),
        "",
        [0x22; 32],
        &bundle,
        node,
    )
    .unwrap();
    let out = cli_cold_sign_offline(&WalletFile::new(&cold_w), &unsigned_uri).unwrap();
    assert_eq!(out.unsigned().unwrap().nonce, 1);
    assert_eq!(out.qr_parts.len(), SignedColdTransfer::SINGLE_KEY_QR_PARTS);
    let resp = cli_cold_broadcast(&bundle, &out.reply, node).unwrap();
    assert!(accepted(&resp), "{resp:?}");
    let after_second = after_first
        .checked_sub(xcr(2))
        .unwrap()
        .checked_sub(fee())
        .unwrap();
    assert_eq!(pocket(&WalletFile::new(&cold_w), node), (after_second, 2));

    // The same reply again moves nothing more.
    let _ = cli_cold_broadcast(&bundle, &out.reply, node);
    assert_eq!(pocket(&WalletFile::new(&cold_w), node), (after_second, 2));
}

#[test]
fn schnorr_only_accounts_and_replies_are_refused_even_where_the_node_registers_them() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("classical");
    let d = spawn_daemon(
        "schnorr_only_accounts_and_replies_are_refused_even_where_the_node_registers_them",
        &dir,
    );
    let node = d.addr;
    let cold_w = dir.join("cold.wallet");
    let shop_w = dir.join("shop.wallet");
    let bundle = dir.join("cold_tx.bundle");
    let cold_master = [0xC0; 32];
    cli_init_wallet(&WalletFile::new(&cold_w), cold_master, node).unwrap();
    cli_init_wallet(&WalletFile::new(&shop_w), [0x5B; 32], node).unwrap();
    let (_, shop_stealth) = cli_stealth_address(&WalletFile::new(&shop_w)).unwrap();
    let (_, watch_key) = cli_export_watch_pubkey_hex(&WalletFile::new(&cold_w)).unwrap();

    // The same seed's Schnorr-only account, as wallets had before hybrid keys. This devnet node
    // registers and funds it.
    let mut classical = legacy_pocket_keypair(&cli_keys_seed(&cold_master));
    let (classical_addr, classical_pk, registration_sig) =
        xcr_sdk::sign_pocket_registration_with_key(
            &xcr_wallet::cli_chain(),
            &mut classical,
            xcr(25),
            xcr(20),
        );
    let registered = rpc_call(
        node,
        &NodeRpcRequest::RegisterPocket {
            address: classical_addr,
            public_key: classical_pk,
            grant_from_miner: xcr(20),
            daily_limit: xcr(25),
            signature: registration_sig,
        },
        std::time::Duration::from_secs(5),
    )
    .unwrap();
    let classical_balance = || match rpc_call(
        node,
        &NodeRpcRequest::GetPocket {
            address: classical_addr,
        },
        std::time::Duration::from_secs(5),
    )
    .unwrap()
    {
        NodeRpcResponse::PocketInfo {
            found: true,
            balance,
            nonce,
            ..
        } => (balance, nonce),
        other => panic!("the devnet node should hold the Schnorr-only account: {other:?}"),
    };
    let (start, _) = classical_balance();
    assert!(!start.is_zero(), "{registered:?}");
    let classical_key_hex = format!(
        "{:02x}{}",
        classical_pk.scheme as u8,
        classical_pk.merkle_root.to_hex()
    );

    // 1. No transfer is prepared from it, and no bundle file is written.
    let err = cli_cold_prepare(
        &classical_key_hex,
        &shop_stealth,
        xcr(3),
        fee(),
        "",
        [0x33; 32],
        &bundle,
        node,
    )
    .unwrap_err();
    assert!(err.to_string().contains("hybrid"), "{err}");
    assert!(!bundle.exists());

    // 2. A bundle written by hand for it (a real prepared bundle with the account swapped in)
    //    and a valid Schnorr signature over that transfer: the reply an attacker who had
    //    broken the Schnorr key would send.
    cli_cold_prepare(
        &watch_key,
        &shop_stealth,
        xcr(3),
        fee(),
        "",
        [0x33; 32],
        &bundle,
        node,
    )
    .unwrap();
    let text = fs::read_to_string(&bundle).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut unsigned = ColdTransferRequest::from_uri(&lines[0]).unwrap().transfer;
    unsigned.from = classical_addr;
    lines[0] = unsigned.to_uri();
    lines[1] = classical_key_hex;
    fs::write(&bundle, lines.join("\n") + "\n").unwrap();

    let tx_id = unsigned.signing_digest(&xcr_wallet::cli_chain());
    let schnorr = classical.sign(tx_id.as_bytes());
    assert!(classical_pk.verify(tx_id.as_bytes(), &schnorr));
    let mut raw = tx_id.as_bytes().to_vec();
    raw.extend_from_slice(&schnorr.to_bytes());

    // In the old single-QR format, exactly as it used to be accepted.
    let old_reply = format!("xcrsigned1_{}", hex_encode(&raw));
    assert_eq!(old_reply.len(), 205);
    let err = refusal(cli_cold_broadcast(&bundle, &old_reply, node));
    assert!(err.contains("hybrid"), "{err}");
    // Dressed up in the current format.
    let new_reply = format!("xcrsigned2_{}", xcr_sdk::text_parts::b64url_encode(&raw));
    let err = refusal(cli_cold_broadcast(&bundle, &new_reply, node));
    assert!(err.contains("hybrid"), "{err}");
    // The cold wallet does not sign for that account either.
    assert!(cli_cold_sign_offline(&WalletFile::new(&cold_w), &unsigned.to_uri()).is_err());

    // 3. With the right (hybrid) account in the bundle, the Schnorr reply is still refused.
    lines[0] = {
        let mut u = unsigned.clone();
        u.from = cli_export_watch_pubkey_hex(&WalletFile::new(&cold_w))
            .unwrap()
            .0;
        u.to_uri()
    };
    lines[1] = watch_key;
    fs::write(&bundle, lines.join("\n") + "\n").unwrap();
    for reply in [&old_reply, &new_reply] {
        assert!(cli_cold_broadcast(&bundle, reply, node).is_err());
    }

    // Nothing moved.
    assert_eq!(classical_balance(), (start, 0));
    assert_eq!(pocket(&WalletFile::new(&cold_w), node).1, 0);
}

#[test]
fn a_cold_wallet_claims_its_private_payments_across_the_air_gap() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("claim");
    let d = spawn_daemon(
        "a_cold_wallet_claims_its_private_payments_across_the_air_gap",
        &dir,
    );
    let node = d.addr;
    let cold_w = dir.join("cold.wallet");
    let shop_w = dir.join("shop.wallet");
    let bundle = dir.join("cold_claim.bundle");
    cli_init_wallet(&WalletFile::new(&cold_w), [0xC0; 32], node).unwrap();
    cli_init_wallet(&WalletFile::new(&shop_w), [0x5B; 32], node).unwrap();
    let (_, cold_stealth) = cli_stealth_address(&WalletFile::new(&cold_w)).unwrap();
    let (_, watch_key) = cli_export_watch_pubkey_hex(&WalletFile::new(&cold_w)).unwrap();
    let view_key = cli_export_view_key(&cold_w).unwrap();
    assert!(view_key.starts_with("xcrview1_"));
    let (start, _) = pocket(&WalletFile::new(&cold_w), node);

    // Nothing to claim yet: no bundle is written.
    let prepared = cli_cold_claim_prepare(&view_key, &watch_key, &bundle, node).unwrap();
    assert!(prepared.found.is_empty() && prepared.bundle.is_none());
    assert!(!bundle.exists());

    // Two private payments to the cold wallet.
    for (n, memo) in [(4, "first"), (2, "second")] {
        let resp = cli_send_bulletproof_payment_with_memo(
            &WalletFile::new(&shop_w),
            cold_stealth.as_bytes(),
            xcr(n),
            fee(),
            memo,
            node,
        )
        .unwrap();
        assert!(accepted(&resp), "{resp:?}");
    }

    // 1. Watch-only: find them with the view key and prepare the claim.
    let prepared = cli_cold_claim_prepare(&view_key, &watch_key, &bundle, node).unwrap();
    assert_eq!(prepared.found.len(), 2);
    let mut memos: Vec<_> = prepared
        .found
        .iter()
        .map(|p| p.memo.clone().unwrap_or_default())
        .collect();
    memos.sort();
    assert_eq!(memos, ["first", "second"]);
    let request = prepared.bundle.unwrap().request;
    assert_eq!(request.claims().len(), 2);

    // A request to claim into another Pocket is refused by the offline device.
    let (_, shop_key) = cli_export_watch_pubkey_hex(&WalletFile::new(&shop_w)).unwrap();
    let to_shop = xcr_cli::cold_claim_prepare(&view_key, &shop_key, node)
        .unwrap()
        .bundle
        .unwrap();
    let err =
        cli_cold_sign_offline(&WalletFile::new(&cold_w), &to_shop.request.to_uri()).unwrap_err();
    assert!(err.to_string().contains("isn't this wallet's own"), "{err}");

    // 2. Offline: sign the claim. 3. Watch-only: send it, from QR parts in any order.
    let out = cli_cold_sign_offline(&WalletFile::new(&cold_w), &request.to_uri()).unwrap();
    assert_eq!(out.review.claims, 2);
    assert!(out.reply.starts_with("xcrclaimsig1_"));
    let parts: Vec<&str> = out.qr_parts.iter().rev().map(|(p, _)| p.as_str()).collect();
    let outcomes = cli_cold_claim_broadcast(&bundle, &parts.join("\n"), node).unwrap();
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes.iter().all(|o| o.accepted), "{outcomes:?}");
    let claimed = outcomes
        .iter()
        .try_fold(Amount::ZERO, |sum, o| sum.checked_add(o.claimed))
        .unwrap();
    assert!(claimed > xcr(5) && claimed <= xcr(6), "{claimed}");
    assert_eq!(
        pocket(&WalletFile::new(&cold_w), node).0,
        start.checked_add(claimed).unwrap()
    );

    // Claimed payments are gone from the next scan.
    let again = cli_cold_claim_prepare(&view_key, &watch_key, &dir.join("again"), node).unwrap();
    assert!(again.found.is_empty(), "{:?}", again.found);
}
