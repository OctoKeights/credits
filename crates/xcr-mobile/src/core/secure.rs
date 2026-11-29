//! Device-bound key storage and biometric unlock.
//!
//! Each platform implements [`SecureStore`] over its hardware-backed store: the iOS Keychain
//! (Secure Enclave–protected, with Face ID / Touch ID access control) and the Android Keystore.
//! The wallet core only sees this trait, so the rules below are the same on every phone.
//!
//! - **Device binding.** The wallet file is encrypted with the passcode *and* a random 32-byte
//!   device key that lives only in the secure store ([`wallet_passphrase`]). A copy of the file
//!   (from a backup, or a rooted phone) can't be brute-forced anywhere else. Losing the device
//!   key means restoring from the recovery phrase, as with a lost phone.
//! - **Biometric unlock.** When turned on, the seed is stored a second time under biometric
//!   access control. Reading it shows the system Face ID / fingerprint prompt; if the enrolled
//!   biometrics change, the OS deletes it and the passcode is needed again.

use std::collections::HashMap;
use std::sync::Mutex;

/// The kind of biometric the phone offers, for labels ("Unlock with Face ID").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Biometric {
    FaceId,
    TouchId,
    OpticId,
    /// Android: fingerprint, face or iris, whatever the phone has enrolled.
    Device,
}

impl Biometric {
    pub fn label(self) -> &'static str {
        match self {
            Self::FaceId => "Face ID",
            Self::TouchId => "Touch ID",
            Self::OpticId => "Optic ID",
            Self::Device => "fingerprint or face",
        }
    }
}

/// Who can read a stored secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Only this app, only on this device, only while the phone is unlocked. Never backed up.
    DeviceOnly,
    /// As above, plus a biometric check on every read. Removed by the OS if the enrolled
    /// biometrics change.
    Biometric,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SecureError {
    /// The user dismissed the biometric prompt.
    Cancelled,
    /// The phone can't do this (no biometrics enrolled, no passcode set, old OS).
    Unavailable(String),
    Failed(String),
}

impl std::fmt::Display for SecureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Cancelled"),
            Self::Unavailable(m) | Self::Failed(m) => f.write_str(m),
        }
    }
}

/// A platform's hardware-backed secret store. Calls may block (a biometric read waits for the
/// user), so the wallet only calls it from its worker thread, never the UI thread.
pub trait SecureStore: Send + Sync {
    /// The biometric this phone can use right now, if any.
    fn biometric(&self) -> Option<Biometric>;

    /// Stores `secret` under `name`, replacing any previous one.
    fn put(&self, name: &str, secret: &[u8], protection: Protection) -> Result<(), SecureError>;

    /// Reads `name`. For a biometric item the OS shows its prompt, with `reason` where the
    /// platform supports one. `Ok(None)` means there is no such item (or the OS removed it).
    fn get(&self, name: &str, reason: &str) -> Result<Option<Vec<u8>>, SecureError>;

    fn remove(&self, name: &str);
}

/// Secret names. Fixed, so a reinstall finds the same items.
pub const DEVICE_KEY: &str = "device-key";
pub const BIOMETRIC_SEED: &str = "biometric-seed";

/// The passphrase the wallet file is encrypted with: the passcode bound to this device's key,
/// or the passcode alone where the phone has no secure store.
pub fn wallet_passphrase(passcode: &str, device_key: Option<&[u8]>) -> String {
    match device_key {
        Some(k) => format!("{passcode}\u{0}device:{}", xcr_sdk::hex_encode(k)),
        None => passcode.to_owned(),
    }
}

/// This phone's device key, making one the first time. `Ok(None)` without a store.
pub fn device_key(store: Option<&dyn SecureStore>) -> Result<Option<Vec<u8>>, SecureError> {
    let Some(store) = store else {
        return Ok(None);
    };
    if let Some(k) = store.get(DEVICE_KEY, "")? {
        return Ok(Some(k));
    }
    let k = xcr_crypto::os_random_32().to_vec();
    store.put(DEVICE_KEY, &k, Protection::DeviceOnly)?;
    Ok(Some(k))
}

/// An in-memory store for tests and the desktop preview. It has no hardware behind it, so it
/// protects nothing; `biometric` only simulates the flow.
pub struct MemoryStore {
    items: Mutex<HashMap<String, (Vec<u8>, Protection)>>,
    biometric: Option<Biometric>,
    /// What the next biometric read does: `true` approves, `false` cancels.
    pub approve: Mutex<bool>,
}

impl MemoryStore {
    pub fn new(biometric: Option<Biometric>) -> Self {
        Self {
            items: Mutex::new(HashMap::new()),
            biometric,
            approve: Mutex::new(true),
        }
    }

    /// Simulates the OS dropping biometric items after the enrolled biometrics change.
    pub fn biometrics_changed(&self) {
        self.items
            .lock()
            .unwrap()
            .retain(|_, (_, p)| *p != Protection::Biometric);
    }
}

impl SecureStore for MemoryStore {
    fn biometric(&self) -> Option<Biometric> {
        self.biometric
    }

    fn put(&self, name: &str, secret: &[u8], protection: Protection) -> Result<(), SecureError> {
        if protection == Protection::Biometric && self.biometric.is_none() {
            return Err(SecureError::Unavailable(
                "No biometrics on this device".into(),
            ));
        }
        self.items
            .lock()
            .unwrap()
            .insert(name.to_owned(), (secret.to_vec(), protection));
        Ok(())
    }

    fn get(&self, name: &str, _reason: &str) -> Result<Option<Vec<u8>>, SecureError> {
        let items = self.items.lock().unwrap();
        let Some((v, p)) = items.get(name) else {
            return Ok(None);
        };
        if *p == Protection::Biometric && !*self.approve.lock().unwrap() {
            return Err(SecureError::Cancelled);
        }
        Ok(Some(v.clone()))
    }

    fn remove(&self, name: &str) {
        self.items.lock().unwrap().remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_key_is_made_once_and_kept() {
        let store = MemoryStore::new(None);
        let a = device_key(Some(&store)).unwrap().unwrap();
        let b = device_key(Some(&store)).unwrap().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
        assert_eq!(device_key(None).unwrap(), None);
    }

    #[test]
    fn a_bound_passphrase_differs_from_the_passcode() {
        let k = [7u8; 32];
        assert_eq!(wallet_passphrase("123456", None), "123456");
        let bound = wallet_passphrase("123456", Some(&k));
        assert_ne!(bound, "123456");
        assert_ne!(bound, wallet_passphrase("123456", Some(&[8u8; 32])));
    }

    #[test]
    fn biometric_items_need_approval_and_vanish_when_biometrics_change() {
        let store = MemoryStore::new(Some(Biometric::FaceId));
        store.put("s", b"x", Protection::Biometric).unwrap();
        *store.approve.lock().unwrap() = false;
        assert_eq!(store.get("s", ""), Err(SecureError::Cancelled));
        *store.approve.lock().unwrap() = true;
        assert_eq!(store.get("s", "").unwrap(), Some(b"x".to_vec()));
        store.biometrics_changed();
        assert_eq!(store.get("s", "").unwrap(), None);
    }
}
