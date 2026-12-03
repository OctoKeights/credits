// SPDX-License-Identifier: Apache-2.0

//! **Guardian keys: registering a fresh one** (`docs/QUANTUM_READINESS.md` item 12).
//!
//! A vault guardian key is a hash-based WOTS+/Merkle key with 1,024 one-time signatures. Each
//! one-time key may sign only once, so signing needs the device's durable leaf counter
//! ([`crate::FileLeafStore`]). A wallet restored from its 24 words has no counter, and refuses
//! to sign rather than risk reusing a one-time key (§3.1).
//!
//! This module lets the account register a **fresh** guardian key on the network instead:
//!
//! - **Only the account key can register one.** The registration is signed by the account's
//!   hybrid Schnorr + ML-DSA-65 key, so a stolen guardian key can never replace the guardian,
//!   and it can't stop or delay its own replacement either.
//! - **Fresh means never used anywhere.** The key is derived from the seed, the generation
//!   number and 32 bytes of new randomness kept on this device, so two devices restored from the
//!   same words never end up with the same key. Its leaf counter starts at 0 on this device.
//! - **A replacement waits a day.** The first guardian key an account registers is in force at
//!   once. A later one takes over [`GUARDIAN_ROTATION_DELAY_SECS`] after it was registered; until
//!   then the key it replaces stays in force. Someone who has stolen the 24 words therefore
//!   can't silently swap the guardian before the owner notices: both apps show the change
//!   while it waits.
//! - **Generations only go up.** Each registration names the next generation number and is
//!   refused otherwise, so an old registration can't be replayed, and a key that was ever
//!   registered for the account can't be registered again.
//!
//! The network's record keeps the latest key and the one in force before it, which is all a
//! verifier needs: [`GuardianRecord::key_in_force`].

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use xcr_crypto::{
    Keypair, OneTimeLeafStore, OneTimeSignError, PublicKey, Signature, SignatureScheme, domain_hash,
};
use xcr_types::{Address, Hash32};

use crate::hex::{hex_decode_array, hex_encode};

/// How long a replacement guardian key waits before it takes over: one day.
pub const GUARDIAN_ROTATION_DELAY_SECS: u64 = 86_400;

/// How far the time a registration names may be from the receiving node's clock.
pub const GUARDIAN_CLOCK_SLACK_SECS: u64 = 600;

/// The network's record of an account's guardian key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardianRecord {
    /// Generation of `root`: 1 for the first key registered, then one more each time.
    pub generation: u32,
    /// Merkle root of the latest registered guardian key.
    pub root: Hash32,
    /// When `root` takes over (unix seconds).
    pub active_from_unix: u64,
    /// The key in force until then ([`Hash32::ZERO`]: none).
    pub previous_root: Hash32,
}

/// Why a guardian key registration is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardianError {
    /// The new key's root is all zeros.
    EmptyKey,
    /// The registration doesn't name the next generation number.
    WrongGeneration { expected: u32 },
    /// The key was registered for this account before.
    KeyAlreadyUsed,
    /// The registration's start time isn't later than the latest key's.
    StartsTooEarly,
    /// The start time doesn't match the receiving node's clock (now for a first key, one day
    /// from now for a replacement, give or take [`GUARDIAN_CLOCK_SLACK_SECS`]).
    WrongStartTime { expected_about: u64 },
}

impl std::fmt::Display for GuardianError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyKey => f.write_str("the guardian key is empty"),
            Self::WrongGeneration { expected } => {
                write!(f, "wrong guardian generation (expected {expected})")
            }
            Self::KeyAlreadyUsed => {
                f.write_str("this guardian key was registered for this account before")
            }
            Self::StartsTooEarly => {
                f.write_str("the new guardian key must start after the latest one")
            }
            Self::WrongStartTime { expected_about } => write!(
                f,
                "the guardian key's start time is off (expected about {expected_about}); check this device's clock"
            ),
        }
    }
}

impl GuardianRecord {
    /// The guardian key in force at `now_unix`, if any.
    pub fn key_in_force(&self, now_unix: u64) -> Option<Hash32> {
        let root = if now_unix >= self.active_from_unix {
            self.root
        } else {
            self.previous_root
        };
        (root != Hash32::ZERO).then_some(root)
    }

    /// True while the latest key is registered but hasn't taken over yet.
    pub fn is_waiting(&self, now_unix: u64) -> bool {
        now_unix < self.active_from_unix
    }

    /// The generation the next registration must name.
    pub fn next_generation(record: Option<&Self>) -> u32 {
        record.map_or(1, |r| r.generation.saturating_add(1))
    }

    /// When a registration sent at `now_unix` should take over: at once for an account's first
    /// guardian key, a day later for a replacement.
    pub fn start_time_for(record: Option<&Self>, now_unix: u64) -> u64 {
        match record {
            None => now_unix,
            Some(_) => now_unix.saturating_add(GUARDIAN_ROTATION_DELAY_SECS),
        }
    }

    /// Checks a registration's start time against the receiving node's clock. Nodes applying
    /// a registration relayed by another node skip this (their clocks differ); everything else
    /// is checked by [`Self::after_registration`], which every node computes the same way.
    pub fn check_start_time(
        record: Option<&Self>,
        active_from_unix: u64,
        now_unix: u64,
    ) -> Result<(), GuardianError> {
        let expected_about = Self::start_time_for(record, now_unix);
        if active_from_unix.abs_diff(expected_about) > GUARDIAN_CLOCK_SLACK_SECS {
            return Err(GuardianError::WrongStartTime { expected_about });
        }
        Ok(())
    }

    /// The record after registering `new_root` as `generation`, taking over at
    /// `active_from_unix`. Deterministic: it reads no clock. A replacement names its own send
    /// time implicitly (`active_from_unix - GUARDIAN_ROTATION_DELAY_SECS`): if the latest key
    /// had taken over by then it becomes the previous key; if it was still waiting, the new
    /// key replaces it and the key before it stays in force.
    pub fn after_registration(
        record: Option<&Self>,
        generation: u32,
        new_root: Hash32,
        active_from_unix: u64,
    ) -> Result<Self, GuardianError> {
        if new_root == Hash32::ZERO {
            return Err(GuardianError::EmptyKey);
        }
        let expected = Self::next_generation(record);
        if generation != expected {
            return Err(GuardianError::WrongGeneration { expected });
        }
        let previous_root = match record {
            None => Hash32::ZERO,
            Some(r) => {
                if new_root == r.root || new_root == r.previous_root {
                    return Err(GuardianError::KeyAlreadyUsed);
                }
                if active_from_unix <= r.active_from_unix {
                    return Err(GuardianError::StartsTooEarly);
                }
                let sent_at = active_from_unix.saturating_sub(GUARDIAN_ROTATION_DELAY_SECS);
                if r.active_from_unix <= sent_at {
                    r.root
                } else {
                    r.previous_root
                }
            }
        };
        Ok(Self {
            generation,
            root: new_root,
            active_from_unix,
            previous_root,
        })
    }
}

/// What the account key signs to register a guardian key. Also the registration's id.
pub fn guardian_register_digest(
    owner: &Address,
    generation: u32,
    new_root: &Hash32,
    active_from_unix: u64,
) -> Hash32 {
    domain_hash(
        "XCR.GUARDIAN.REGISTER.V1",
        &[
            owner.as_bytes(),
            &generation.to_le_bytes(),
            new_root.as_bytes(),
            &active_from_unix.to_le_bytes(),
        ],
    )
}

/// A registration, signed by the account key and ready to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedGuardianRegistration {
    pub tx_id: Hash32,
    pub owner: Address,
    pub owner_pubkey: PublicKey,
    pub generation: u32,
    pub new_root: Hash32,
    pub active_from_unix: u64,
    pub sig: Vec<u8>,
}

/// Signs a registration of `new_root` with the account key derived from `master_seed`.
pub fn sign_guardian_registration(
    master_seed: &[u8; 32],
    generation: u32,
    new_root: Hash32,
    active_from_unix: u64,
) -> SignedGuardianRegistration {
    let mut kp = crate::wallet_keys::pocket_keypair(master_seed);
    let owner = kp.address();
    let tx_id = guardian_register_digest(&owner, generation, &new_root, active_from_unix);
    let sig = crate::wallet_keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    SignedGuardianRegistration {
        tx_id,
        owner,
        owner_pubkey: kp.public_key(),
        generation,
        new_root,
        active_from_unix,
        sig,
    }
}

/// Checks a registration's signature: it must come from the account's own hybrid key. A
/// guardian (WOTS+) key, a Schnorr-only key or a multisig policy can never register one.
pub fn verify_guardian_registration_sig(
    owner: &Address,
    owner_pubkey: &PublicKey,
    tx_id: &Hash32,
    sig: &[u8],
) -> bool {
    owner_pubkey.scheme == crate::wallet_keys::ACCOUNT_SCHEME
        && owner_pubkey.to_address() == *owner
        && Signature::from_bytes(sig).is_some_and(|s| owner_pubkey.verify(tx_id.as_bytes(), &s))
}

/// The secret seed of a fresh guardian key. `device_entropy` is new randomness kept on the
/// device that registered the key, so the same 24 words restored twice never give the same key.
pub fn fresh_guardian_seed(
    master_seed: &[u8; 32],
    owner: &Address,
    generation: u32,
    device_entropy: &[u8; 32],
) -> [u8; 32] {
    domain_hash(
        "XCR.GUARDIAN.FRESH_KEY.V1",
        &[
            master_seed,
            owner.as_bytes(),
            &generation.to_le_bytes(),
            device_entropy,
        ],
    )
    .0
}

/// The guardian key this device created, as remembered in [`GUARDIAN_KEY_FILE`]. Holds no
/// secret: the key itself is rebuilt from the wallet seed and `device_entropy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceGuardianKey {
    pub generation: u32,
    pub device_entropy: [u8; 32],
    pub root: Hash32,
}

/// File in the wallet's folder that remembers the device's guardian key.
pub const GUARDIAN_KEY_FILE: &str = "guardian-key.txt";
const GUARDIAN_KEY_MAGIC: &str = "XCR_GUARDIAN_KEY_V1";

impl DeviceGuardianKey {
    /// Makes a fresh key for `generation` from the seed and new OS randomness.
    pub fn create(master_seed: &[u8; 32], owner: &Address, generation: u32) -> Self {
        let device_entropy = xcr_crypto::os_random_32();
        let kp = Self::keypair_for(master_seed, owner, generation, &device_entropy);
        Self {
            generation,
            device_entropy,
            root: kp.public_key().merkle_root,
        }
    }

    fn keypair_for(
        master_seed: &[u8; 32],
        owner: &Address,
        generation: u32,
        entropy: &[u8; 32],
    ) -> Keypair {
        Keypair::from_seed(
            SignatureScheme::WotsPlusMerkle,
            fresh_guardian_seed(master_seed, owner, generation, entropy),
        )
    }

    /// Rebuilds the signing key. `None` if `master_seed` isn't the wallet this key belongs to.
    pub fn keypair(&self, master_seed: &[u8; 32], owner: &Address) -> Option<Keypair> {
        let kp = Self::keypair_for(master_seed, owner, self.generation, &self.device_entropy);
        (kp.public_key().merkle_root == self.root).then_some(kp)
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::WotsPlusMerkle,
            merkle_root: self.root,
        }
    }

    pub fn path_in(dir: &Path) -> PathBuf {
        dir.join(GUARDIAN_KEY_FILE)
    }

    /// Reads the device's key from `dir`. `Ok(None)` when it has none.
    pub fn load(dir: &Path) -> io::Result<Option<Self>> {
        let text = match fs::read_to_string(Self::path_in(dir)) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "malformed guardian key file");
        let mut parts = text.split_whitespace();
        if parts.next() != Some(GUARDIAN_KEY_MAGIC) {
            return Err(bad());
        }
        let generation = parts.next().and_then(|g| g.parse().ok()).ok_or_else(bad)?;
        let device_entropy = parts
            .next()
            .and_then(hex_decode_array::<32>)
            .ok_or_else(bad)?;
        let root = parts
            .next()
            .and_then(hex_decode_array::<32>)
            .map(Hash32::from_bytes)
            .ok_or_else(bad)?;
        if parts.next().is_some() {
            return Err(bad());
        }
        Ok(Some(Self {
            generation,
            device_entropy,
            root,
        }))
    }

    /// Writes the key to `dir` durably (temporary file, `fsync`, rename), replacing any older
    /// one. Call it, and register the key's leaf counter, **before** sending the registration,
    /// so a key the network knows is never one this device has forgotten.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let path = Self::path_in(dir);
        let tmp = path.with_extension("txt.tmp");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            writeln!(
                f,
                "{GUARDIAN_KEY_MAGIC} {} {} {}",
                self.generation,
                hex_encode(&self.device_entropy),
                self.root.to_hex()
            )?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)
    }

    /// Signs a vault recovery authorization with this key, reserving a one-time key in
    /// `leaf_store` first, so no one-time key is ever used twice.
    pub fn authorize<S: OneTimeLeafStore + ?Sized>(
        &self,
        master_seed: &[u8; 32],
        owner: &Address,
        message: &[u8],
        leaf_store: &mut S,
    ) -> Result<Signature, OneTimeSignError> {
        let mut kp = self.keypair(master_seed, owner).ok_or_else(|| {
            OneTimeSignError::StoreFailed(String::from("guardian key doesn't match this wallet"))
        })?;
        kp.sign_one_time(message, leaf_store)
    }
}

/// Checks a guardian authorization against the network's record at `now_unix`: it must verify
/// under the guardian key in force then (accepting either stateful `WotsPlusMerkle` or stateless
/// post-quantum `HybridSchnorr25519MlDsa65`, `docs/LONG_TERM_SUSTAINABILITY.md` #20).
pub fn verify_guardian_authorization(
    record: &GuardianRecord,
    now_unix: u64,
    message: &[u8],
    sig: &Signature,
) -> bool {
    let Some(root) = record.key_in_force(now_unix) else {
        return false;
    };
    let scheme = match sig {
        Signature::PqWots { .. } => SignatureScheme::WotsPlusMerkle,
        Signature::Hybrid { .. } => SignatureScheme::HybridSchnorr25519MlDsa65,
        _ => return false,
    };
    PublicKey {
        scheme,
        merkle_root: root,
    }
    .verify(message, sig)
}

/// **Stateless Post-Quantum Vault Guardian Key** (`HybridSchnorr25519MlDsa65`,
/// `docs/LONG_TERM_SUSTAINABILITY.md` #20).
///
/// Unlike stateful `WOTS+` guardian trees (`1,024` one-time leaves + mandatory disk counter), a
/// stateless hybrid guardian key:
/// - Can sign **unlimited** vault recovery / cancellation authorizations across 100+ years, and
/// - Recovers cleanly on a brand-new device from `(guardian_seed, owner, generation)` alone
///   without risking one-time key reuse if the previous device's disk was destroyed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatelessGuardianKey {
    pub generation: u32,
    pub root: Hash32,
}

impl StatelessGuardianKey {
    pub fn derive(guardian_seed: &[u8; 32], owner: &Address, generation: u32) -> Self {
        let kp = Self::keypair_for(guardian_seed, owner, generation);
        Self {
            generation,
            root: kp.public_key().merkle_root,
        }
    }

    fn keypair_for(guardian_seed: &[u8; 32], owner: &Address, generation: u32) -> Keypair {
        let derived = domain_hash(
            "XCR.GUARDIAN.STATELESS_HYBRID.V1",
            &[guardian_seed, owner.as_bytes(), &generation.to_le_bytes()],
        )
        .0;
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, derived)
    }

    /// Signs `message` with a self-contained hybrid signature (`Signature::Hybrid` embedding its
    /// `HybridKeyBundle` committed to by `self.root`), requiring **no** local leaf counter file.
    pub fn authorize(
        &self,
        guardian_seed: &[u8; 32],
        owner: &Address,
        message: &[u8],
    ) -> Option<Signature> {
        let mut kp = Self::keypair_for(guardian_seed, owner, self.generation);
        if kp.public_key().merkle_root != self.root {
            return None;
        }
        kp.sign_publishing_key_bundle(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(b: u8) -> Hash32 {
        Hash32::from_bytes([b; 32])
    }

    #[test]
    fn first_key_is_in_force_at_once_and_a_replacement_waits_a_day() {
        let t0 = 1_900_000_000;
        let first = GuardianRecord::after_registration(None, 1, root(1), t0).unwrap();
        assert_eq!(first.key_in_force(t0), Some(root(1)));
        assert!(!first.is_waiting(t0));

        let start = GuardianRecord::start_time_for(Some(&first), t0 + 100);
        assert_eq!(start, t0 + 100 + GUARDIAN_ROTATION_DELAY_SECS);
        let second = GuardianRecord::after_registration(Some(&first), 2, root(2), start).unwrap();
        assert_eq!(second.previous_root, root(1));
        // The old key stays in force until the new one takes over.
        assert_eq!(second.key_in_force(start - 1), Some(root(1)));
        assert!(second.is_waiting(start - 1));
        assert_eq!(second.key_in_force(start), Some(root(2)));
    }

    #[test]
    fn a_replacement_registered_while_another_waits_replaces_the_waiting_one() {
        let t0 = 1_900_000_000;
        let first = GuardianRecord::after_registration(None, 1, root(1), t0).unwrap();
        let s2 = t0 + 60 + GUARDIAN_ROTATION_DELAY_SECS;
        let second = GuardianRecord::after_registration(Some(&first), 2, root(2), s2).unwrap();
        // Sent an hour later, while key 2 still waits: key 1 stays in force, key 2 never does.
        let s3 = s2 + 3_600;
        let third = GuardianRecord::after_registration(Some(&second), 3, root(3), s3).unwrap();
        assert_eq!(third.previous_root, root(1));
        assert_eq!(third.key_in_force(s2 + 10), Some(root(1)));
        assert_eq!(third.key_in_force(s3), Some(root(3)));
    }

    #[test]
    fn registrations_must_name_the_next_generation_and_a_new_key() {
        let t0 = 1_900_000_000;
        assert_eq!(
            GuardianRecord::after_registration(None, 2, root(1), t0),
            Err(GuardianError::WrongGeneration { expected: 1 })
        );
        assert_eq!(
            GuardianRecord::after_registration(None, 1, Hash32::ZERO, t0),
            Err(GuardianError::EmptyKey)
        );
        let first = GuardianRecord::after_registration(None, 1, root(1), t0).unwrap();
        let later = t0 + GUARDIAN_ROTATION_DELAY_SECS;
        // Replaying generation 1, or re-registering the same key, is refused.
        assert_eq!(
            GuardianRecord::after_registration(Some(&first), 1, root(9), later),
            Err(GuardianError::WrongGeneration { expected: 2 })
        );
        assert_eq!(
            GuardianRecord::after_registration(Some(&first), 2, root(1), later),
            Err(GuardianError::KeyAlreadyUsed)
        );
        assert_eq!(
            GuardianRecord::after_registration(Some(&first), 2, root(2), t0),
            Err(GuardianError::StartsTooEarly)
        );
    }

    #[test]
    fn start_time_must_match_the_clock() {
        let now = 1_900_000_000;
        assert!(GuardianRecord::check_start_time(None, now + 30, now).is_ok());
        assert!(GuardianRecord::check_start_time(None, now + 3_600, now).is_err());
        let rec = GuardianRecord::after_registration(None, 1, root(1), now).unwrap();
        // A replacement claiming to start now is refused: it must wait a day.
        assert!(GuardianRecord::check_start_time(Some(&rec), now, now).is_err());
        assert!(
            GuardianRecord::check_start_time(Some(&rec), now + GUARDIAN_ROTATION_DELAY_SECS, now)
                .is_ok()
        );
    }

    #[test]
    fn only_the_account_key_can_register_and_guardian_signatures_verify_against_the_record() {
        let seed = [0x61; 32];
        let owner = crate::wallet_keys::pocket_keypair(&seed).address();
        let t0 = 1_900_000_000;

        let dir = std::env::temp_dir().join(format!("xcr-guardian-keys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key = DeviceGuardianKey::create(&seed, &owner, 1);
        key.save(&dir).unwrap();
        assert_eq!(DeviceGuardianKey::load(&dir).unwrap(), Some(key));
        // Another device restored from the same words makes a different key.
        assert_ne!(DeviceGuardianKey::create(&seed, &owner, 1).root, key.root);

        let reg = sign_guardian_registration(&seed, 1, key.root, t0);
        assert_eq!(reg.owner, owner);
        assert!(verify_guardian_registration_sig(
            &reg.owner,
            &reg.owner_pubkey,
            &reg.tx_id,
            &reg.sig
        ));
        // The guardian key can't sign its own replacement: wrong scheme, wrong address.
        let mut store = crate::FileLeafStore::open(dir.join("leaves")).unwrap();
        store.register_new_key(&key.root).unwrap();
        let forged = key
            .authorize(&seed, &owner, reg.tx_id.as_bytes(), &mut store)
            .unwrap();
        assert!(!verify_guardian_registration_sig(
            &owner,
            &key.public_key(),
            &reg.tx_id,
            &forged.to_bytes()
        ));

        let record = GuardianRecord::after_registration(None, 1, key.root, t0).unwrap();
        let sig = key
            .authorize(&seed, &owner, b"recover the vault", &mut store)
            .unwrap();
        assert!(verify_guardian_authorization(
            &record,
            t0,
            b"recover the vault",
            &sig
        ));
        assert!(!verify_guardian_authorization(
            &record,
            t0,
            b"something else",
            &sig
        ));
        // The wrong wallet can't use the key.
        assert!(key.keypair(&[0x62; 32], &owner).is_none());
        let _ = fs::remove_dir_all(&dir);

        // Stateless post-quantum guardian key (#20) signs unlimited times with zero leaf counter:
        let guardian_seed = [0x99; 32];
        let stateless = StatelessGuardianKey::derive(&guardian_seed, &owner, 1);
        let stateless_rec =
            GuardianRecord::after_registration(None, 1, stateless.root, t0).unwrap();
        let sig1 = stateless
            .authorize(&guardian_seed, &owner, b"vault-cancel-1")
            .unwrap();
        let sig2 = stateless
            .authorize(&guardian_seed, &owner, b"vault-cancel-2")
            .unwrap();
        assert!(verify_guardian_authorization(
            &stateless_rec,
            t0,
            b"vault-cancel-1",
            &sig1
        ));
        assert!(verify_guardian_authorization(
            &stateless_rec,
            t0,
            b"vault-cancel-2",
            &sig2
        ));
        assert!(stateless.authorize(&[0x44; 32], &owner, b"wrong").is_none());
    }
}
