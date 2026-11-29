//! A wallet whose seed an earlier build made guessable is flagged, and the move to a new wallet
//! saves and shows the replacement before any money moves. Offline: nothing here is confirmed,
//! so nothing is sent.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::secure::{DEVICE_KEY, wallet_passphrase};
use xcr_mobile::core::{
    Command, Controller, MemoryStore, Network, SecureStore, Snapshot, WalletMove,
};

const PASSCODE: &str = "correct horse";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-move-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn wait(ctrl: &Controller, what: &str, done: impl Fn(&Snapshot) -> bool) -> Arc<Snapshot> {
    let start = Instant::now();
    loop {
        let s = ctrl.snapshot();
        if done(&s) && s.busy.is_none() {
            return s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start(dir: &Path, store: &Arc<MemoryStore>) -> Controller {
    let store: Arc<dyn SecureStore> = store.clone();
    let ctrl = Controller::start(dir.to_path_buf(), Arc::new(|| {}), Some(store));
    // Mainnet skips the practice-network faucet call, so the test stays offline.
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl
}

#[test]
fn new_wallets_are_current() {
    let dir = temp_dir("new");
    let store = Arc::new(MemoryStore::new(None));
    let ctrl = start(&dir, &store);
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready());
    assert!(!s.seed_outdated);
    assert_eq!(s.wallet_move, WalletMove::Idle);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_old_wallet_is_flagged_and_its_replacement_is_saved_first() {
    let dir = temp_dir("old");
    let store = Arc::new(MemoryStore::new(None));
    let ctrl = start(&dir, &store);

    // Words from an earlier build: a seed without this version's mark.
    let old_seed = [42u8; 32];
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: Some(xcr_sdk::encode_mnemonic_24(&old_seed)),
    });
    let s = wait(&ctrl, "restore", |s| s.ready());
    assert!(s.seed_outdated, "a restored old seed is flagged");

    // The wrong passcode makes nothing.
    ctrl.send(Command::PrepareWalletMove {
        passcode: "not it at all".into(),
    });
    let s = wait(&ctrl, "refusal", |s| s.toast.is_some());
    assert_eq!(s.wallet_move, WalletMove::Idle);
    assert!(!dir.join("wallet-move-pending.dat").exists());

    ctrl.send(Command::PrepareWalletMove {
        passcode: PASSCODE.into(),
    });
    let s = wait(&ctrl, "new wallet", |s| {
        matches!(s.wallet_move, WalletMove::Ready { .. })
    });
    let WalletMove::Ready { words, .. } = &s.wallet_move else {
        unreachable!()
    };
    let new_seed = xcr_sdk::decode_mnemonic_24(words).unwrap();
    assert!(xcr_sdk::is_current_seed(&new_seed));
    assert_ne!(new_seed, old_seed);

    // Saved before any money moves, sealed like the wallet itself.
    let key = store.get(DEVICE_KEY, "").unwrap();
    let file = std::fs::read(dir.join("wallet-move-pending.dat")).unwrap();
    let opened =
        xcr_sdk::open_wallet_bytes(&file, Some(&wallet_passphrase(PASSCODE, key.as_deref())))
            .unwrap();
    assert_eq!(*opened.as_bytes(), new_seed);

    // Starting again shows the same words: money may already be on its way to that wallet.
    ctrl.send(Command::DismissWalletMove);
    wait(&ctrl, "dismissed", |s| s.wallet_move == WalletMove::Idle);
    ctrl.send(Command::PrepareWalletMove {
        passcode: PASSCODE.into(),
    });
    let s = wait(&ctrl, "same wallet", |s| {
        matches!(s.wallet_move, WalletMove::Ready { .. })
    });
    assert!(matches!(&s.wallet_move, WalletMove::Ready { words: w, .. } if w == words));

    // The wallet in use hasn't changed.
    assert!(s.seed_outdated);
    let _ = std::fs::remove_dir_all(&dir);
}
