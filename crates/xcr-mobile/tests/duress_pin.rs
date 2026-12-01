//! The duress PIN end to end through the wallet controller: set it, unlock with it and see only
//! the decoy, lock, and find the real wallet and its files untouched.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_cli::wallet_safety::SafetyAction;
use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};

const PASSCODE: &str = "correct horse";
const PIN: &str = "135790";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-duress-{tag}-{}", std::process::id()));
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

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn the_duress_pin_opens_only_the_decoy() {
    let dir = temp_dir("flow");
    let store = Arc::new(MemoryStore::new(None));
    let ctrl = start(&dir, &store);

    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready());
    let me = s.address;
    let my_words = ctrl.recovery_words().unwrap();
    let file_len = std::fs::read(dir.join("wallet.dat")).unwrap().len();

    // A contact, saved in the real wallet's encrypted notebook.
    ctrl.send(Command::Safety(SafetyCommand::Notebook(
        SafetyAction::AddContact {
            name: "Maya".into(),
            address: "xcr1_9f2c41aa0b7e".into(),
        },
    )));
    wait(&ctrl, "contact", |s| s.safety.notebook.contacts.len() == 1);

    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    let s = wait(&ctrl, "duress on", |s| s.safety.duress_on);
    let (decoy_short, decoy_words) = s.safety.new_decoy.clone().unwrap();
    assert_ne!(decoy_words, my_words);
    // Same file size as before: nothing shows a decoy was added.
    assert_eq!(
        std::fs::read(dir.join("wallet.dat")).unwrap().len(),
        file_len
    );
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let before = files(&dir);

    // Unlock with the duress PIN: the decoy, and nothing of the real wallet.
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let s = wait(&ctrl, "decoy", |s| s.ready());
    assert_eq!(s.short_address, decoy_short);
    assert_ne!(s.address, me);
    assert!(!s.safety.duress_on, "the decoy shows the duress PIN as off");
    assert!(s.safety.notebook.contacts.is_empty(), "no real contacts");
    assert_eq!(ctrl.recovery_words().unwrap(), decoy_words);

    // What the decoy saves stays out of the app's folder.
    ctrl.send(Command::Safety(SafetyCommand::Notebook(
        SafetyAction::AddContact {
            name: "Decoy friend".into(),
            address: "@friend".into(),
        },
    )));
    wait(&ctrl, "decoy contact", |s| {
        s.safety.notebook.contacts.len() == 1
    });
    ctrl.send(Command::SetHideFigures(true));
    wait(&ctrl, "hide figures", |s| s.hide_figures);
    assert_eq!(files(&dir), before, "the decoy wrote to the app's folder");

    // Inside the decoy, "setting a duress PIN" can't touch the real wallet.
    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PIN.into(),
        pin: "24680".into(),
        decoy_words: String::new(),
    }));
    wait(&ctrl, "pretend duress", |s| s.safety.duress_on);

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    assert_eq!(files(&dir), before);

    // The real wallet, its contact and its PIN state are as they were.
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    let s = wait(&ctrl, "real", |s| s.ready() && s.address == me);
    assert!(s.safety.duress_on);
    assert_eq!(s.safety.notebook.contacts[0].name, "Maya");
    assert_eq!(ctrl.recovery_words().unwrap(), my_words);
    // The PIN set inside the decoy was never saved.
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: "24680".into(),
    });
    let s = wait(&ctrl, "refused", wrong);
    assert!(s.locked);

    // Turning it off: the PIN no longer opens anything.
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    wait(&ctrl, "real again", |s| s.ready());
    ctrl.send(Command::Safety(SafetyCommand::RemoveDuressPin {
        passcode: PASSCODE.into(),
    }));
    wait(&ctrl, "duress off", |s| !s.safety.duress_on);
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let s = wait(&ctrl, "pin refused", wrong);
    assert!(s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Locked, with the wrong-passcode message showing.
fn wrong(s: &Snapshot) -> bool {
    s.locked && s.toast.as_ref().is_some_and(|t| t.0 == "Wrong passcode.")
}
