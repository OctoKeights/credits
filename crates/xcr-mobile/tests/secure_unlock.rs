//! Device binding and biometric unlock, end to end through the wallet controller, against the
//! in-memory secure store. The platform stores (Keychain, Keystore) implement the same trait.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::secure::{DEVICE_KEY, wallet_passphrase};
use xcr_mobile::core::{
    Biometric, Command, Controller, MemoryStore, Network, SecureStore, Snapshot,
};

const PASSCODE: &str = "correct horse";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-secure-{tag}-{}", std::process::id()));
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

fn last_toast(s: &Snapshot) -> String {
    s.toast.as_ref().map(|t| t.0.clone()).unwrap_or_default()
}

fn start(dir: &Path, store: &Arc<MemoryStore>) -> Controller {
    let store: Arc<dyn SecureStore> = store.clone();
    let ctrl = Controller::start(dir.to_path_buf(), Arc::new(|| {}), Some(store));
    // Mainnet skips the practice-network faucet call, so the test stays offline.
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl
}

#[test]
fn device_bound_wallet_and_biometric_unlock() {
    let dir = temp_dir("flow");
    let store = Arc::new(MemoryStore::new(Some(Biometric::FaceId)));
    let ctrl = start(&dir, &store);

    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready());
    assert!(s.device_bound, "a new wallet is bound to the device");
    let me = s.address;

    // The file alone doesn't open with the passcode; it needs the device key too.
    let file = std::fs::read(dir.join("wallet.dat")).unwrap();
    assert!(xcr_sdk::open_wallet_bytes(&file, Some(PASSCODE)).is_err());
    let key = store.get(DEVICE_KEY, "").unwrap().unwrap();
    assert!(
        xcr_sdk::open_wallet_bytes(&file, Some(&wallet_passphrase(PASSCODE, Some(&key)))).is_ok()
    );

    // Passcode unlock still works.
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: "wrong passcode".into(),
    });
    let s = wait(&ctrl, "wrong passcode", |s| s.toast.is_some());
    assert!(s.locked);
    assert_eq!(last_toast(&s), "Wrong passcode.");
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    assert_eq!(wait(&ctrl, "unlock", |s| s.ready()).address, me);

    // Turning Face ID on needs the right passcode.
    ctrl.send(Command::EnableBiometric {
        passcode: "nope nope".into(),
    });
    std::thread::sleep(Duration::from_millis(50));
    assert!(!wait(&ctrl, "refused", |_| true).biometric_unlock);
    ctrl.send(Command::EnableBiometric {
        passcode: PASSCODE.into(),
    });
    wait(&ctrl, "biometric on", |s| s.biometric_unlock);

    // Face ID unlocks; a cancelled prompt leaves it locked and says nothing.
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::DismissToast);
    *store.approve.lock().unwrap() = false;
    ctrl.send(Command::UnlockWithBiometric);
    std::thread::sleep(Duration::from_millis(50));
    let s = wait(&ctrl, "cancel", |_| true);
    assert!(s.locked && s.toast.is_none());
    *store.approve.lock().unwrap() = true;
    ctrl.send(Command::UnlockWithBiometric);
    assert_eq!(wait(&ctrl, "face id", |s| s.ready()).address, me);

    // New fingerprints or a new face: the OS drops the item and the app turns the option off.
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    store.biometrics_changed();
    ctrl.send(Command::UnlockWithBiometric);
    let s = wait(&ctrl, "changed", |s| !s.biometric_unlock);
    assert!(s.locked);
    assert!(last_toast(&s).starts_with("Face ID changed"));

    // Settings survive a restart.
    drop(ctrl);
    let again = start(&dir, &store);
    let s = again.snapshot();
    assert!(s.locked && s.device_bound && !s.biometric_unlock);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_older_passcode_only_wallet_is_bound_on_unlock() {
    let dir = temp_dir("migrate");
    std::fs::create_dir_all(&dir).unwrap();
    let seed = [0x42u8; 32];
    let file = xcr_sdk::encrypt_wallet_seed(&seed, PASSCODE, [1; 16], 1).unwrap();
    std::fs::write(dir.join("wallet.dat"), file).unwrap();

    let store = Arc::new(MemoryStore::new(None));
    let ctrl = start(&dir, &store);
    assert!(!ctrl.snapshot().device_bound);
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    let s = wait(&ctrl, "unlock", |s| s.ready());
    assert!(s.device_bound);
    // The wallet's mainnet address: keys are per network.
    let mainnet_keys = xcr_sdk::network_seed(&seed, xcr_consensus::NetworkProfile::Mainnet);
    assert_eq!(s.address, xcr_sdk::pocket_keypair(&mainnet_keys).address());
    let file = std::fs::read(dir.join("wallet.dat")).unwrap();
    assert!(xcr_sdk::open_wallet_bytes(&file, Some(PASSCODE)).is_err());

    // And it still opens with the passcode after a restart.
    drop(ctrl);
    let again = start(&dir, &store);
    again.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    assert_eq!(wait(&again, "unlock", |s| s.ready()).address, s.address);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn without_a_store_the_passcode_alone_works() {
    let dir = temp_dir("nostore");
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), None);
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready());
    assert!(!s.device_bound && s.biometric.is_none());
    let file = std::fs::read(dir.join("wallet.dat")).unwrap();
    assert!(xcr_sdk::open_wallet_bytes(&file, Some(PASSCODE)).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}
