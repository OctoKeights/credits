// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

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

pub use xcr_contracts::guardian_keys::*;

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

    /// Reads the device's key from `dir`. `Ok(None)` when it has none. A file a newer version of
    /// Credits wrote is refused with [`xcr_secrets::key_file::newer_format_error`] (kind
    /// [`io::ErrorKind::Unsupported`]): a caller must not replace it.
    pub fn load(dir: &Path) -> io::Result<Option<Self>> {
        let path = Self::path_in(dir);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        xcr_secrets::key_file::GUARDIAN_KEY.refuse_newer(&path, text.as_bytes())?;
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
        xcr_durable_fs::rename_durably(&tmp, &path)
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
        // A key file a newer version wrote is refused, so no caller replaces it.
        let path = DeviceGuardianKey::path_in(&dir);
        let saved = fs::read(&path).unwrap();
        fs::write(&path, b"XCR_GUARDIAN_KEY_V2 1 a b c\n").unwrap();
        let err = DeviceGuardianKey::load(&dir).unwrap_err();
        assert!(xcr_secrets::key_file::is_newer_format_error(&err), "{err}");
        fs::write(&path, saved).unwrap();
        // Another device restored from the same words makes a different key.
        assert_ne!(DeviceGuardianKey::create(&seed, &owner, 1).root, key.root);

        let reg = sign_guardian_registration(&crate::TEST_CHAIN, &seed, 1, key.root, t0);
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
