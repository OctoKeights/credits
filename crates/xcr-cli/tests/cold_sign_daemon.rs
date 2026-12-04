// SPDX-License-Identifier: Apache-2.0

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

use xcr_cli::{
    cli_cold_broadcast, cli_cold_prepare, cli_cold_sign_offline, cli_export_watch_pubkey_hex,
    cli_get_balance, cli_init_wallet, cli_keys_seed, cli_shutdown_daemon, cli_stealth_address,
};
use xcr_net::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_node::run_node_daemon;
use xcr_sdk::{SignedColdTransfer, UnsignedColdTransfer, hex_encode, legacy_pocket_keypair};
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
    match cli_get_balance(wallet, node).unwrap().1 {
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
    cli_init_wallet(&cold_w, [0xC0; 32], node).unwrap();
    cli_init_wallet(&shop_w, [0x5B; 32], node).unwrap();
    let (_, shop_stealth) = cli_stealth_address(&shop_w).unwrap();
    let (cold_addr, watch_key) = cli_export_watch_pubkey_hex(&cold_w).unwrap();
    let (start, nonce) = pocket(&cold_w, node);
    assert_eq!(nonce, 0);

    // 1. Watch-only: prepare. The request fits one QR code.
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
    assert_eq!(unsigned_uri.len(), 255);
    assert!(!request_qr.is_empty());

    // 2. Air-gapped: sign. The reply is a hybrid signature, shown as nine QR codes.
    let out = cli_cold_sign_offline(&cold_w, &unsigned_uri).unwrap();
    assert_eq!(out.unsigned.from, cold_addr);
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
    // A reply this wallet made for a different transfer.
    let mut other = out.unsigned.clone();
    other.amount = xcr(19);
    let other_reply = cli_cold_sign_offline(&cold_w, &other.to_uri()).unwrap();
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
    assert_eq!(pocket(&cold_w, node), (start, 0));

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
    assert_eq!(pocket(&cold_w, node), (after_first, 1));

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
    let out = cli_cold_sign_offline(&cold_w, &unsigned_uri).unwrap();
    assert_eq!(out.unsigned.nonce, 1);
    assert_eq!(out.qr_parts.len(), SignedColdTransfer::SINGLE_KEY_QR_PARTS);
    let resp = cli_cold_broadcast(&bundle, &out.reply, node).unwrap();
    assert!(accepted(&resp), "{resp:?}");
    let after_second = after_first
        .checked_sub(xcr(2))
        .unwrap()
        .checked_sub(fee())
        .unwrap();
    assert_eq!(pocket(&cold_w, node), (after_second, 2));

    // The same reply again moves nothing more.
    let _ = cli_cold_broadcast(&bundle, &out.reply, node);
    assert_eq!(pocket(&cold_w, node), (after_second, 2));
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
    cli_init_wallet(&cold_w, cold_master, node).unwrap();
    cli_init_wallet(&shop_w, [0x5B; 32], node).unwrap();
    let (_, shop_stealth) = cli_stealth_address(&shop_w).unwrap();
    let (_, watch_key) = cli_export_watch_pubkey_hex(&cold_w).unwrap();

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
    let mut unsigned = UnsignedColdTransfer::from_uri(&lines[0]).unwrap();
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
    assert!(cli_cold_sign_offline(&cold_w, &unsigned.to_uri()).is_err());

    // 3. With the right (hybrid) account in the bundle, the Schnorr reply is still refused.
    lines[0] = {
        let mut u = unsigned.clone();
        u.from = cli_export_watch_pubkey_hex(&cold_w).unwrap().0;
        u.to_uri()
    };
    lines[1] = watch_key;
    fs::write(&bundle, lines.join("\n") + "\n").unwrap();
    for reply in [&old_reply, &new_reply] {
        assert!(cli_cold_broadcast(&bundle, reply, node).is_err());
    }

    // Nothing moved.
    assert_eq!(classical_balance(), (start, 0));
    assert_eq!(pocket(&cold_w, node).1, 0);
}
