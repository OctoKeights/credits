//! On-device persistence: settings and the Safety Vault ledger.
//!
//! The wallet file itself uses the same `XCRENC01` keystore format as `xcr-desktop`.

use std::fs;
use std::path::{Path, PathBuf};

use xcr_types::VaultState;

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
        self.dir.join(xcr_sdk::VAULT_LEDGER_FILE)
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

/// Reads the Safety Vault ledger (format shared with Credits Desktop via `xcr_sdk`).
pub fn load_vault(paths: &Paths, vault: &mut VaultState) {
    if let Ok(raw) = fs::read_to_string(paths.vault()) {
        xcr_sdk::apply_vault_ledger(vault, &raw);
    }
}

pub fn save_vault(paths: &Paths, vault: &VaultState) {
    let _ = write_atomic(
        &paths.vault(),
        xcr_sdk::format_vault_ledger(vault).as_bytes(),
    );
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
}
