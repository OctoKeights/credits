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

//! Duress PIN, file side, shared by Credits Desktop and Credits Mobile (`xcr_sdk::duress`).
//!
//! [`unlock_and_pair`] opens a wallet file and turns an older one-slot file into the two-slot
//! form; [`set_duress_pin`] and [`remove_duress_pin`] change the decoy; [`DecoyScratch`] is the
//! throwaway folder a decoy session writes to instead of the app's data folder.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_sdk::key_file::{self, SEALED_WALLET};
use xcr_sdk::{
    DuressError, KeystoreError, OpenedWallet, clear_decoy, decode_mnemonic_24,
    is_paired_wallet_bytes, keystore_needs_upgrade, newer_wallet_format, open_and_pair, set_decoy,
};

/// The error for a wallet file a newer version of Credits wrote, if `raw` (read from `path`) is
/// one ([`newer_wallet_format`]).
pub(crate) fn refuse_newer_wallet(path: &Path, raw: &[u8]) -> io::Result<()> {
    match newer_wallet_format(raw) {
        Some(magic) => Err(key_file::newer_format_error(
            path,
            SEALED_WALLET.what,
            &String::from_utf8_lossy(&magic),
        )),
        None => Ok(()),
    }
}

/// Reads the wallet file at `path`. A file a newer version of Credits wrote is refused (kind
/// [`io::ErrorKind::Unsupported`], telling the user to upgrade), so nothing here opens it or
/// writes over it.
pub fn read_wallet_file(path: &Path) -> io::Result<Vec<u8>> {
    let raw = fs::read(path)?;
    refuse_newer_wallet(path, &raw)?;
    Ok(raw)
}

/// Writes a wallet file so a crash never leaves half a file and no other user can read it: a
/// new owner-only temporary file, `fsync`, a rename over `path`, and the folder synced
/// ([`xcr_sdk::owner_only::write_owner_only_file`]). A wallet file a newer version of Credits
/// wrote is never replaced: that is refused like [`read_wallet_file`].
pub fn write_wallet_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // A file that cannot be read is left to the write itself to report.
    if let Ok(raw) = fs::read(path) {
        refuse_newer_wallet(path, &raw)?;
    }
    xcr_sdk::owner_only::write_owner_only_file(path, bytes)
}

/// Moves the wallet file at `path` from an older format to the current one, after `old` (its
/// bytes) has opened with its passphrase: `old` is kept beside it as `<name>.v<old>.bak`
/// (owner-only) and `new` replaces the file atomically ([`key_file::replace_keeping_backup`]).
/// The backup is deleted at the next successful open ([`forget_migration_backups`]).
pub fn migrate_wallet_file(path: &Path, old: &[u8], new: &[u8]) -> io::Result<()> {
    key_file::replace_keeping_backup(path, &SEALED_WALLET, old, new).map(|_| ())
}

/// Deletes the backups an earlier migration left beside `path`. Call it only once the wallet
/// file at `path` has opened in the current format. Failing to delete one is not an error.
pub fn forget_migration_backups(path: &Path) {
    let _ = key_file::remove_migration_backups(path);
}

/// The `io::Error` for a keystore error: [`io::ErrorKind::Unsupported`] for a file a newer
/// version wrote, [`io::ErrorKind::PermissionDenied`] otherwise.
pub(crate) fn keystore_io_err(e: KeystoreError) -> io::Error {
    let kind = match e {
        KeystoreError::NewerFormat(_) => io::ErrorKind::Unsupported,
        _ => io::ErrorKind::PermissionDenied,
    };
    io::Error::new(kind, e.to_string())
}

/// Opens the wallet file at `path` with `passphrase`. An older file (one-slot, or an older KDF)
/// is moved to the current two-slot form first, keeping the old file as a backup
/// ([`migrate_wallet_file`]), so every wallet the apps hold looks the same on disk. A file a
/// newer version wrote is refused and left as it is.
pub fn unlock_and_pair(path: &Path, passphrase: &str) -> io::Result<OpenedWallet> {
    let raw = read_wallet_file(path)?;
    let (opened, converted) = open_and_pair(&raw, passphrase).map_err(keystore_io_err)?;
    match converted {
        Some(file) => migrate_wallet_file(path, &raw, &file)?,
        None if !keystore_needs_upgrade(&raw) => forget_migration_backups(path),
        None => {}
    }
    Ok(opened)
}

/// Reads the wallet file for a duress-PIN change, in the apps' wording.
fn read_for_duress(path: &Path) -> Result<Vec<u8>, String> {
    read_wallet_file(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => "No wallet on this device.".to_owned(),
        _ => e.to_string(),
    })
}

/// Sets up a duress PIN for the wallet at `path`. `password` must open the real wallet
/// (already transformed the way the app seals it). The decoy is restored from `decoy_words`, or
/// made new. Returns the decoy's seed, so the app can show its address and words once.
pub fn set_duress_pin(
    path: &Path,
    password: &str,
    pin: &str,
    decoy_words: Option<&str>,
) -> Result<[u8; 32], String> {
    let raw = read_for_duress(path)?;
    let raw = if is_paired_wallet_bytes(&raw) {
        raw
    } else {
        let (_, converted) =
            open_and_pair(&raw, password).map_err(|_| DuressError::WrongPassword.to_string())?;
        converted
            .ok_or("Protect this wallet with a password before adding a duress PIN.")?
            .to_vec()
    };
    let decoy = match decoy_words.map(str::trim).filter(|w| !w.is_empty()) {
        Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}"))?,
        None => xcr_sdk::new_master_seed(),
    };
    let file = set_decoy(&raw, password, &decoy, pin).map_err(|e| e.to_string())?;
    write_wallet_file(path, &file).map_err(|e| format!("Couldn't save the wallet: {e}"))?;
    Ok(decoy)
}

/// Removes the duress PIN: the decoy's slot becomes random bytes again. The decoy wallet itself
/// still exists on the network; its recovery words still open it.
pub fn remove_duress_pin(path: &Path, password: &str) -> Result<(), String> {
    let raw = read_for_duress(path)?;
    let file = clear_decoy(&raw, password).map_err(|e| e.to_string())?;
    write_wallet_file(path, &file).map_err(|e| format!("Couldn't save the wallet: {e}"))
}

/// The folder a decoy session uses for everything it would otherwise write to the app's data
/// folder (history, settings, notebook). It sits in the system's temp folder under a random
/// name and is deleted when the decoy locks, so the app's own folder never shows a second
/// wallet.
#[derive(Debug)]
pub struct DecoyScratch {
    dir: PathBuf,
}

impl DecoyScratch {
    pub fn create() -> io::Result<Self> {
        let dir = std::env::temp_dir().join(xcr_sdk::hex_encode(&xcr_crypto::os_random_16()[..8]));
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for DecoyScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::encode_mnemonic_24;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xcr-safety-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn duress_pin_round_trip_on_disk() {
        let dir = temp("duress");
        let path = dir.join("wallet.dat");
        let main = xcr_sdk::new_master_seed();
        let one_slot =
            xcr_sdk::seal_legacy_xcrenc03(&main, "hunter22", xcr_crypto::os_random_16(), 1)
                .unwrap();
        fs::write(&path, one_slot).unwrap();

        // Unlocking turns the file into the two-slot form.
        let o = unlock_and_pair(&path, "hunter22").unwrap();
        assert_eq!(o.seed.as_bytes(), &main);
        assert!(is_paired_wallet_bytes(&fs::read(&path).unwrap()));

        let decoy = set_duress_pin(&path, "hunter22", "2580", None).unwrap();
        let d = unlock_and_pair(&path, "2580").unwrap();
        assert!(d.role.is_decoy());
        assert_eq!(d.seed.as_bytes(), &decoy);
        assert_eq!(
            unlock_and_pair(&path, "hunter22").unwrap().role,
            xcr_sdk::SlotRole::Guarded
        );
        // The decoy can't remove the duress PIN.
        assert!(remove_duress_pin(&path, "2580").is_err());

        // Restoring a known decoy from its words.
        let words = encode_mnemonic_24(&decoy);
        assert_eq!(
            set_duress_pin(&path, "hunter22", "1470", Some(&words)).unwrap(),
            decoy
        );
        assert!(unlock_and_pair(&path, "2580").is_err());

        remove_duress_pin(&path, "hunter22").unwrap();
        assert!(unlock_and_pair(&path, "1470").is_err());
        assert_eq!(
            unlock_and_pair(&path, "hunter22").unwrap().role,
            xcr_sdk::SlotRole::Alone
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decoy_scratch_folder_is_removed_on_drop() {
        let s = DecoyScratch::create().unwrap();
        let p = s.path().to_path_buf();
        fs::write(p.join("x"), b"1").unwrap();
        drop(s);
        assert!(!p.exists());
    }
}
