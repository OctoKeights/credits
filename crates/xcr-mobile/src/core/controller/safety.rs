//! The Safeguards screen's commands, the duress PIN's decoy session, and the hooks that keep
//! contacts, envelopes and alerts up to date.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! The wallet-side logic is shared with Credits Desktop in `xcr_cli::wallet_safety` and
//! `xcr_cli::duress_pin`.

use xcr_cli::duress_pin::{remove_duress_pin, set_duress_pin, unlock_and_pair};
use xcr_cli::wallet_safety::{self, SafetyAction, SafetyView, notebook_path};
use xcr_sdk::{
    DuressError, MIN_DURESS_PIN_LEN, OpenedWallet, SlotRole, WalletNotebook, decode_mnemonic_24,
    is_paired_wallet_bytes, open_paired_wallet, reseal_slot, seal_paired_wallet,
};
use xcr_types::Amount;

use super::{Shared, Worker, mutate, read, toast};
use crate::core::net::Network;
use crate::core::secure::{DEVICE_KEY, device_key, wallet_passphrase};
use crate::core::state::Snapshot;
use crate::core::storage::{Paths, Settings, load_vault, write_atomic};

/// What the Safeguards screen asks for.
#[derive(Debug)]
pub enum SafetyCommand {
    Notebook(SafetyAction),
    SetDuressPin {
        passcode: String,
        pin: String,
        decoy_words: String,
    },
    RemoveDuressPin {
        passcode: String,
    },
}

fn mainnet(st: &Snapshot) -> bool {
    st.network == Network::Mainnet
}

/// Loads the wallet's notebook into the snapshot after an unlock.
pub(super) fn load_view(paths: &Paths, st: &mut Snapshot, seed: &[u8; 32], role: SlotRole) {
    st.safety = SafetyView {
        notebook: WalletNotebook::load(&notebook_path(&paths.data(), st.address), seed),
        duress_on: role == SlotRole::Guarded,
        ..SafetyView::default()
    };
}

/// After switching network: the notebook of the wallet's address there (keys and addresses are
/// per network). The rest of the session stays as it is.
pub(super) fn reload_notebook(paths: &Paths, st: &mut Snapshot, seed: &[u8; 32]) {
    st.safety.notebook = WalletNotebook::load(&notebook_path(&paths.data(), st.address), seed);
}

/// Forgets everything shown for the wallet that was open, for a decoy session that must start
/// from nothing.
pub(super) fn clear_wallet_view(st: &mut Snapshot) {
    let fresh = Snapshot::default();
    st.handle = fresh.handle;
    st.balance = fresh.balance;
    st.vault = fresh.vault;
    st.swaps = fresh.swaps;
    st.fiat = fresh.fiat;
    st.activity = fresh.activity;
    st.wallet_move = fresh.wallet_move;
    st.ownership = fresh.ownership;
    st.payments = fresh.payments;
    st.together = fresh.together;
    st.safety = fresh.safety;
    st.last_sync = None;
    // A decoy made on this phone was never "backed up" here; don't nag about it.
    st.backup_confirmed = true;
}

/// After a decoy session: the real wallet's saved settings and files again.
pub(super) fn restore_real_view(paths: &Paths, st: &mut Snapshot) {
    clear_wallet_view(st);
    let s = Settings::load(paths);
    st.handle = s.handle;
    st.backup_confirmed = s.backup_confirmed;
    st.appearance = s.appearance;
    st.hide_figures = s.hide_figures;
    st.network = s.network;
    load_vault(paths, &mut st.vault);
    st.swaps.local_secrets = xcr_cli::swaps::load_swap_secrets(&paths.dir);
    st.fiat.escrows = xcr_cli::swaps::load_fiat_escrows(&paths.dir);
}

/// After the history noticed a balance change, or a private payment came in.
pub(super) fn alert(state: &Shared, kind: &str, amount: Amount) {
    mutate(state, |st| {
        if let Some(text) = wallet_safety::after_balance_change(&mut st.safety, kind, amount) {
            toast(st, text, true);
        }
    });
}

impl Worker {
    /// Opens the wallet file with the passcode, bound to this device's key if it is, and says
    /// which wallet opened. An older one-slot file becomes two-slot on the way, and an older
    /// wallet that isn't bound yet gets bound.
    pub(super) fn open_with_role(&self, passcode: &str) -> Result<OpenedWallet, String> {
        let path = self.paths.wallet();
        if !path.exists() {
            return Err("No wallet on this device.".into());
        }
        if !read(&self.state).device_bound {
            let o = unlock_and_pair(&path, passcode).map_err(|_| "Wrong passcode.")?;
            if !o.role.is_decoy() {
                self.bind_to_device(&o, passcode);
            }
            return Ok(o);
        }
        let store = self.store().ok_or(
            "This wallet is tied to secure storage this app can't reach. \
             Restore it from your recovery phrase.",
        )?;
        let key = store
            .get(DEVICE_KEY, "")
            .map_err(|e| format!("Couldn't read this phone's secure storage: {e}"))?
            .ok_or(
                "This phone's secure storage no longer has the key for this wallet. \
                 Restore it from your recovery phrase.",
            )?;
        // A decoy added before the wallet was bound to this phone opens with the PIN alone.
        unlock_and_pair(&path, &wallet_passphrase(passcode, Some(&key)))
            .or_else(|_| unlock_and_pair(&path, passcode))
            .map_err(|_| "Wrong passcode.".into())
    }

    /// Re-encrypts the wallet's own slot so it only opens on this device, leaving the other slot
    /// (random bytes or the decoy) as it is. Best effort: without a store, or if it fails, the
    /// wallet stays passcode-only and still works.
    pub(super) fn bind_to_device(&self, opened: &OpenedWallet, passcode: &str) {
        let Ok(Some(key)) = device_key(self.store()) else {
            return;
        };
        let pass = wallet_passphrase(passcode, Some(&key));
        let seed = opened.seed.as_bytes();
        let raw = std::fs::read(self.paths.wallet()).unwrap_or_default();
        let file = match opened.slot {
            Some(slot) if is_paired_wallet_bytes(&raw) => {
                reseal_slot(&raw, slot, seed, &pass, opened.role)
            }
            _ => seal_paired_wallet(seed, &pass),
        };
        let Ok(file) = file else { return };
        // Check the new file opens before replacing the old one.
        if open_paired_wallet(&file, &pass).is_ok_and(|o| o.seed.as_bytes() == seed)
            && write_atomic(&self.paths.wallet(), &file).is_ok()
        {
            mutate(&self.state, |st| st.device_bound = true);
            self.save_settings();
        }
    }

    /// The passphrase this wallet's file is sealed with for `passcode`.
    fn sealing_pass(&self, passcode: &str) -> Result<String, String> {
        if !read(&self.state).device_bound {
            return Ok(passcode.to_owned());
        }
        let key = device_key(self.store())
            .map_err(|e| format!("Couldn't use this phone's secure storage: {e}"))?;
        Ok(wallet_passphrase(passcode, key.as_deref()))
    }

    /// Starts or ends the decoy session for what just opened, and loads its notebook.
    pub(super) fn begin_session(&self, role: SlotRole) {
        if role.is_decoy() {
            self.paths.begin_decoy();
        } else {
            self.paths.end_decoy();
        }
        mutate(&self.state, |st| {
            if role.is_decoy() {
                clear_wallet_view(st);
            }
        });
    }

    /// After the identity is applied: the notebook for this wallet.
    pub(super) fn load_notebook(&self, seed: &[u8; 32], role: SlotRole) {
        mutate(&self.state, |st| load_view(&self.paths, st, seed, role));
    }

    /// On lock: ends a decoy session and puts the real wallet's view back.
    pub(super) fn end_session(&self) {
        let was_decoy = self.paths.end_decoy();
        mutate(&self.state, |st| {
            st.safety = SafetyView::default();
            if was_decoy {
                restore_real_view(&self.paths, st);
            }
        });
    }

    fn save_notebook(&self, seed: &[u8; 32]) {
        let st = read(&self.state);
        let path = notebook_path(&self.paths.data(), st.address);
        let _ = st.safety.notebook.save(&path, seed);
    }

    /// After a send went through: remember the recipient, fill the envelope, raise alerts.
    pub(super) fn safety_after_send(&self, seed: &[u8; 32], to: &str, amount: Amount) {
        mutate(&self.state, |st| {
            let main = mainnet(st);
            wallet_safety::after_send(&mut st.safety, to, amount, main);
        });
        self.save_notebook(seed);
    }

    pub(super) fn handle_safety(&self, cmd: SafetyCommand) {
        let Some(seed) = self.seed() else { return };
        match cmd {
            SafetyCommand::Notebook(action) => {
                let mut view = read(&self.state).safety.clone();
                let res = wallet_safety::apply(action, &mut view);
                mutate(&self.state, |st| st.safety = view);
                match res {
                    Ok(true) => self.save_notebook(&seed),
                    Ok(false) => {}
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::SetDuressPin {
                passcode,
                pin,
                decoy_words,
            } => {
                let words = Some(decoy_words.as_str()).filter(|w| !w.trim().is_empty());
                let res = self.set_pin(&passcode, &pin, words);
                match res {
                    Ok(decoy) => {
                        mutate(&self.state, |st| {
                            st.safety.duress_on = true;
                            st.safety.show_new_decoy(&decoy, st.network.profile());
                        });
                        self.ok("Duress PIN is on.");
                    }
                    Err(e) => self.fail(e),
                }
            }
            SafetyCommand::RemoveDuressPin { passcode } => {
                let res = if self.paths.decoy_open() {
                    self.check_passcode(&passcode)
                } else {
                    self.sealing_pass(&passcode)
                        .and_then(|p| remove_duress_pin(&self.paths.wallet(), &p))
                };
                match res {
                    Ok(()) => {
                        mutate(&self.state, |st| {
                            st.safety.duress_on = false;
                            st.safety.new_decoy = None;
                        });
                        self.ok("Duress PIN is off.");
                    }
                    Err(e) => self.fail(e),
                }
            }
        }
    }

    fn check_passcode(&self, passcode: &str) -> Result<(), String> {
        self.open_with_role(passcode)
            .map(|_| ())
            .map_err(|_| DuressError::WrongPassword.to_string())
    }

    fn set_pin(&self, passcode: &str, pin: &str, words: Option<&str>) -> Result<[u8; 32], String> {
        if pin.chars().count() < MIN_DURESS_PIN_LEN {
            return Err(DuressError::PinTooShort.to_string());
        }
        if pin == passcode {
            return Err(DuressError::PinIsPassword.to_string());
        }
        if self.paths.decoy_open() {
            // The decoy can't hold a second decoy: it looks the same, but lasts only until it
            // locks (docs/GETTING_STARTED.md, "Duress PIN").
            self.check_passcode(passcode)?;
            return match words {
                Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}")),
                None => Ok(xcr_sdk::new_master_seed()),
            };
        }
        // After a biometric unlock the app can't tell a duress PIN is set; don't replace it.
        if self
            .open_with_role(passcode)
            .is_ok_and(|o| o.role == SlotRole::Guarded)
        {
            mutate(&self.state, |st| st.safety.duress_on = true);
            return Err("A duress PIN is already set. Turn it off first to change it.".into());
        }
        let pass = self.sealing_pass(passcode)?;
        let pin_pass = self.sealing_pass(pin)?;
        set_duress_pin(&self.paths.wallet(), &pass, &pin_pass, words)
    }

    /// Turning on biometric unlock inside the decoy: the same steps on screen, but the stored
    /// biometric copy (of the real wallet) is left alone.
    pub(super) fn decoy_open(&self) -> bool {
        self.paths.decoy_open()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decoy_session_hides_the_real_wallet_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("xcr-mobile-decoy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(dir.clone());
        Settings {
            handle: "@me".into(),
            backup_confirmed: true,
            ..Settings::default()
        }
        .save(&paths);
        let mut st = Snapshot {
            handle: "@me".into(),
            ..Snapshot::default()
        };

        paths.begin_decoy();
        assert!(paths.decoy_open());
        let scratch = paths.data();
        assert_ne!(scratch, dir);
        clear_wallet_view(&mut st);
        assert!(
            st.handle.is_empty(),
            "the decoy must not show the real handle"
        );
        // Settings saved inside the decoy never reach the real folder.
        Settings {
            handle: "@decoy".into(),
            ..Settings::default()
        }
        .save(&paths);
        assert!(scratch.join("settings.txt").exists());

        assert!(paths.end_decoy());
        assert!(!scratch.exists(), "the throwaway folder is deleted on lock");
        restore_real_view(&paths, &mut st);
        assert_eq!(st.handle, "@me");
        assert!(st.backup_confirmed);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
