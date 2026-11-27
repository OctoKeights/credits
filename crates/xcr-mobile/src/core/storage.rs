//! On-device persistence: settings and the Safety Vault ledger.
//!
//! The wallet file itself uses the same `XCRENC01` keystore format as `xcr-desktop`.

use std::fs;
use std::path::{Path, PathBuf};

use xcr_types::{Address, Amount, PendingWithdrawal, VaultState};

use super::net::Network;

pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    pub fn new(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        Self { dir }
    }

    pub fn wallet(&self) -> PathBuf {
        self.dir.join("wallet.dat")
    }

    fn settings(&self) -> PathBuf {
        self.dir.join("settings.txt")
    }

    fn vault(&self) -> PathBuf {
        self.dir.join("vault_state.txt")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub dark_mode: bool,
    pub hide_figures: bool,
    pub network: Network,
    pub handle: String,
    pub backup_confirmed: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            dark_mode: false,
            hide_figures: false,
            network: Network::Testnet,
            handle: String::new(),
            backup_confirmed: false,
        }
    }
}

impl Settings {
    pub fn load(paths: &Paths) -> Self {
        let mut s = Self::default();
        let Ok(raw) = fs::read_to_string(paths.settings()) else {
            return s;
        };
        for line in raw.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "dark_mode" => s.dark_mode = v == "1",
                "hide_figures" => s.hide_figures = v == "1",
                "network" => s.network = Network::from_code(v),
                "handle" => s.handle = v.to_owned(),
                "backup_confirmed" => s.backup_confirmed = v == "1",
                _ => {}
            }
        }
        s
    }

    pub fn save(&self, paths: &Paths) {
        let body = format!(
            "dark_mode={}\nhide_figures={}\nnetwork={}\nhandle={}\nbackup_confirmed={}\n",
            u8::from(self.dark_mode),
            u8::from(self.hide_figures),
            self.network.code(),
            self.handle,
            u8::from(self.backup_confirmed),
        );
        let _ = write_atomic(&paths.settings(), body.as_bytes());
    }
}

/// Reads the vault ledger. The format matches `xcr-desktop`'s `vault_state.txt`.
pub fn load_vault(paths: &Paths, vault: &mut VaultState) {
    let Ok(raw) = fs::read_to_string(paths.vault()) else {
        return;
    };
    vault.pending.clear();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("balance_bits=")
            && let Ok(bits) = v.trim().parse()
        {
            vault.balance = Amount::from_bits(bits);
        } else if let Some(v) = line.strip_prefix("next_id=")
            && let Ok(id) = v.trim().parse::<u64>()
        {
            vault.next_withdrawal_id = id.max(1);
        } else if let Some(v) = line.strip_prefix("pending=") {
            let parts: Vec<&str> = v.split(':').collect();
            if let [id, bits, unlock] = parts[..]
                && let (Ok(id), Ok(bits), Ok(unlock_at_ms)) =
                    (id.parse(), bits.parse(), unlock.parse())
            {
                vault.pending.push(PendingWithdrawal {
                    id,
                    destination: Address::default(),
                    amount: Amount::from_bits(bits),
                    unlock_at_ms,
                });
            }
        }
    }
}

pub fn save_vault(paths: &Paths, vault: &VaultState) {
    let mut body = format!(
        "balance_bits={}\nnext_id={}\n",
        vault.balance.bits(),
        vault.next_withdrawal_id
    );
    for w in &vault.pending {
        body.push_str(&format!(
            "pending={}:{}:{}\n",
            w.id,
            w.amount.bits(),
            w.unlock_at_ms
        ));
    }
    let _ = write_atomic(&paths.vault(), body.as_bytes());
}

/// Writes through a temp file and renames, so a crash or the OS killing a backgrounded app can't
/// leave a half-written wallet or ledger behind.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_types::Hash32;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xcr-mobile-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn settings_round_trip() {
        let paths = Paths::new(temp_dir("settings"));
        let s = Settings {
            dark_mode: true,
            hide_figures: true,
            network: Network::Mainnet,
            handle: "@alice.xcr".into(),
            backup_confirmed: true,
        };
        s.save(&paths);
        assert_eq!(Settings::load(&paths), s);
        let _ = fs::remove_dir_all(&paths.dir);
    }

    #[test]
    fn vault_round_trip() {
        let paths = Paths::new(temp_dir("vault"));
        let mut v = VaultState::new(Amount::from_bits(5_000_000), 86_400_000, 2, Hash32::ZERO);
        v.queue_withdrawal(Address::default(), Amount::from_bits(1_000_000), 1_000)
            .unwrap();
        save_vault(&paths, &v);
        let mut back = VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO);
        load_vault(&paths, &mut back);
        assert_eq!(back.balance, v.balance);
        assert_eq!(back.next_withdrawal_id, v.next_withdrawal_id);
        assert_eq!(back.pending.len(), 1);
        assert_eq!(back.pending[0].amount, Amount::from_bits(1_000_000));
        let _ = fs::remove_dir_all(&paths.dir);
    }
}
