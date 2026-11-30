//! The apps' payment features end to end on a real daemon process: limited keys, covered fees,
//! pre-signed transfers on payment lanes and local-currency invoices. Each test drives the same
//! `xcr_cli::payments` code Credits Desktop and Credits Mobile call.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use xcr_cli::payments::{KeyStatus, PaymentsAction, PaymentsCtx, PaymentsView, run};
use xcr_cli::{cli_get_balance, cli_init_wallet, cli_session_spend, cli_shutdown_daemon};
use xcr_net::NodeRpcResponse;
use xcr_node::run_node_daemon;
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

const CHILD_DAEMON_ENV: &str = "XCR_TEST_PAYMENTS_DAEMON_DATADIR";

struct DaemonGuard {
    child: Option<Child>,
    _stdout: Option<BufReader<std::process::ChildStdout>>,
    addr: SocketAddr,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(addr) = self.child.as_ref().map(|_| self.addr) {
            let _ = cli_shutdown_daemon(addr);
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Runs the daemon when this test binary was started as the child for `test_name`.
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
    let dir = env::temp_dir().join(format!("xcr_payments_daemon_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn balance(wallet: &Path, node: SocketAddr) -> Amount {
    match cli_get_balance(wallet, node).unwrap().1 {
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

#[test]
fn limited_key_issue_spend_list_and_revoke() {
    if child_daemon() {
        return;
    }
    let dir = temp_dir("limited");
    let d = spawn_daemon("limited_key_issue_spend_list_and_revoke", &dir);
    let node = d.addr;
    let alice_seed = [0xA7; 32];
    let alice = dir.join("alice.wallet");
    let shop = dir.join("shop.wallet");
    cli_init_wallet(&alice, alice_seed, node).unwrap();
    let (shop_addr, _) = cli_init_wallet(&shop, [0x5B; 32], node).unwrap();
    let alice_start = balance(&alice, node);
    let shop_start = balance(&shop, node);

    let ctx = PaymentsCtx {
        seed: Some(alice_seed),
        node,
        dir: &dir,
        network: "practice",
        now_unix: now(),
    };
    let mut view = PaymentsView::default();
    run(
        PaymentsAction::IssueLimitedKey {
            label: "Arcade".into(),
            max_spend: xcr(5),
            recipient: hex(&shop_addr),
            valid_for_secs: 86_400,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    let key = view.new_limited_key.clone().unwrap();
    assert_eq!(view.limited_keys[0].allowed_recipient, Some(shop_addr));

    // The app pays the shop with the key alone; Alice's seed isn't involved.
    let spend = cli_session_spend(&key.uri, &hex(&shop_addr), xcr(2), None, [1; 16], node).unwrap();
    assert!(
        matches!(
            spend,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "{spend:?}"
    );
    assert_eq!(
        balance(&alice, node),
        alice_start
            .checked_sub(xcr(2).saturating_add(fee()))
            .unwrap()
    );
    assert_eq!(balance(&shop, node), shop_start.saturating_add(xcr(2)));

    // The wallet's list shows what was spent.
    run(PaymentsAction::RefreshLimitedKeys, &ctx, &mut view).unwrap();
    assert_eq!(view.limited_keys[0].spent, Some(xcr(2)));
    assert_eq!(view.limited_keys[0].status(now()), KeyStatus::Active);
    assert_eq!(view.limited_keys[0].remaining(), xcr(3));

    // Past the cap is refused.
    let over = cli_session_spend(&key.uri, &hex(&shop_addr), xcr(4), None, [2; 16], node).unwrap();
    assert!(
        matches!(
            over,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ),
        "{over:?}"
    );

    // Revoked: nothing more can be spent.
    run(
        PaymentsAction::RevokeLimitedKey {
            session_id: key.session_id,
        },
        &ctx,
        &mut view,
    )
    .unwrap();
    assert!(view.new_limited_key.is_none());
    assert_eq!(view.limited_keys[0].status(now()), KeyStatus::Revoked);
    let after = cli_session_spend(&key.uri, &hex(&shop_addr), xcr(1), None, [3; 16], node).unwrap();
    assert!(
        matches!(
            after,
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
        ),
        "{after:?}"
    );
    assert_eq!(balance(&shop, node), shop_start.saturating_add(xcr(2)));
}
