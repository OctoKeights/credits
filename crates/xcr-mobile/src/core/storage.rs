//! On-device persistence: settings and the Safety Vault ledger.
//!
//! The wallet file itself uses the same `XCRENC01` keystore format as `xcr-desktop`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use xcr_cli::duress_pin::DecoyScratch;
use xcr_types::VaultState;

use super::net::Network;
use super::state::Appearance;

pub struct Paths {
    /// The app's data folder. Wallet data goes through [`Paths::data`] instead.
    pub dir: PathBuf,
    /// While the duress PIN's decoy is open: the throwaway folder its data goes to, so the
    /// app's folder never shows a second wallet (`xcr_cli::duress_pin`).
    decoy: Mutex<Option<DecoyScratch>>,
}

impl Paths {
    pub fn new(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        Self {
            dir,
            decoy: Mutex::new(None),
        }
    }

    pub fn wallet(&self) -> PathBuf {
        self.dir.join("wallet.dat")
    }

    /// Where wallet data (history, settings, vault, notebook...) is read and written: the data
    /// folder, or the decoy session's throwaway folder.
    pub fn data(&self) -> PathBuf {
        match self.decoy.lock().unwrap().as_ref() {
            Some(s) => s.path().to_path_buf(),
            None => self.dir.clone(),
        }
    }

    /// Starts a decoy session.
    pub fn begin_decoy(&self) {
        *self.decoy.lock().unwrap() = DecoyScratch::create().ok();
    }

    /// Ends a decoy session, deleting its folder. `true` if one was open.
    pub fn end_decoy(&self) -> bool {
        self.decoy.lock().unwrap().take().is_some()
    }

    pub fn decoy_open(&self) -> bool {
        self.decoy.lock().unwrap().is_some()
    }

    fn settings(&self) -> PathBuf {
        self.data().join("settings.txt")
    }

    fn vault(&self) -> PathBuf {
        self.data().join(xcr_sdk::VAULT_LEDGER_FILE)
    }

    fn vault_for_network(&self, network: Network) -> PathBuf {
        self.data().join(format!("vault-{}.dat", network.code()))
    }

    fn handle_for_network(&self, network: Network) -> PathBuf {
        self.data().join(format!("handle-{}.txt", network.code()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub appearance: Appearance,
    pub hide_figures: bool,
    pub network: Network,
    pub handle: String,
    pub backup_confirmed: bool,
    /// The wallet file is encrypted with this device.s key as well as the passcode.
    pub device_bound: bool,
    pub biometric_unlock: bool,
    /// Phone mining choices (`core::mining`).
    pub mining: crate::core::mining::MiningPrefs,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            appearance: Appearance::System,
            hide_figures: false,
            network: Network::Testnet,
            handle: String::new(),
            backup_confirmed: false,
            device_bound: false,
            biometric_unlock: false,
            mining: crate::core::mining::MiningPrefs::default(),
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
                "appearance" => s.appearance = Appearance::from_code(v),
                // Settings from before the System option: keep the user's choice.
                "dark_mode" if v == "1" => s.appearance = Appearance::Dark,
                "hide_figures" => s.hide_figures = v == "1",
                "network" => s.network = Network::from_code(v),
                "handle" => s.handle = v.to_owned(),
                "backup_confirmed" => s.backup_confirmed = v == "1",
                "device_bound" => s.device_bound = v == "1",
                "biometric_unlock" => s.biometric_unlock = v == "1",
                "mining_enabled" => s.mining.enabled = v == "1",
                "mining_mobile_data" => s.mining.allow_mobile_data = v == "1",
                "mining_min_battery" => {
                    if let Ok(p) = v.parse() {
                        s.mining.min_battery_percent = p;
                    }
                }
                "mining_max_temp" => {
                    if let Ok(t) = v.parse() {
                        s.mining.max_temperature_c = t;
                    }
                }
                "mining_intensity" => {
                    s.mining.intensity = crate::core::mining::Intensity::from_code(v);
                }
                _ => {}
            }
        }
        s
    }

    pub fn save(&self, paths: &Paths) {
        let body = format!(
            "appearance={}\nhide_figures={}\nnetwork={}\nhandle={}\nbackup_confirmed={}\n\
             device_bound={}\nbiometric_unlock={}\nmining_enabled={}\nmining_mobile_data={}\n\
             mining_min_battery={}\nmining_max_temp={}\nmining_intensity={}\n",
            self.appearance.code(),
            u8::from(self.hide_figures),
            self.network.code(),
            self.handle,
            u8::from(self.backup_confirmed),
            u8::from(self.device_bound),
            u8::from(self.biometric_unlock),
            u8::from(self.mining.enabled),
            u8::from(self.mining.allow_mobile_data),
            self.mining.min_battery_percent,
            self.mining.max_temperature_c,
            self.mining.intensity.code(),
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

/// Reads the cached Safety Vault state scoped strictly to `network` so Practice data never
/// bleeds into Mainnet.
pub fn load_vault_for_network(paths: &Paths, network: Network, vault: &mut VaultState) {
    if let Ok(raw) = fs::read_to_string(paths.vault_for_network(network)) {
        xcr_sdk::apply_vault_ledger(vault, &raw);
    } else if network == Network::Testnet {
        load_vault(paths, vault);
    }
}

pub fn save_vault_for_network(paths: &Paths, network: Network, vault: &VaultState) {
    let _ = write_atomic(
        &paths.vault_for_network(network),
        xcr_sdk::format_vault_ledger(vault).as_bytes(),
    );
}

/// Reads the claimed `@handle` scoped to `network`, falling back to `settings.handle` only when
/// `network == settings.network`.
pub fn load_network_handle(paths: &Paths, network: Network, settings: &Settings) -> String {
    if let Ok(raw) = fs::read_to_string(paths.handle_for_network(network)) {
        return raw.trim().to_owned();
    }
    if network == settings.network {
        settings.handle.clone()
    } else {
        String::new()
    }
}

pub fn save_network_handle(paths: &Paths, network: Network, handle: &str) {
    let _ = write_atomic(&paths.handle_for_network(network), handle.trim().as_bytes());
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
            appearance: Appearance::Dark,
            hide_figures: true,
            network: Network::Mainnet,
            handle: "@alice.xcr".into(),
            backup_confirmed: true,
            device_bound: true,
            biometric_unlock: true,
            mining: crate::core::mining::MiningPrefs {
                enabled: true,
                allow_mobile_data: true,
                min_battery_percent: 70,
                max_temperature_c: 36,
                intensity: crate::core::mining::Intensity::Full,
            },
        };
        s.save(&paths);
        assert_eq!(Settings::load(&paths), s);
        let _ = fs::remove_dir_all(&paths.dir);
    }
}
