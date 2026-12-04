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

use xcr_sdk::{
    DuressError, OpenedWallet, clear_decoy, decode_mnemonic_24, is_paired_wallet_bytes,
    open_and_pair, set_decoy,
};

/// Writes a wallet file through a temp file and a rename, so a crash never leaves half a file.
pub fn write_wallet_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    xcr_durable_fs::write_synced(&tmp, bytes)?;
    xcr_durable_fs::rename_durably(&tmp, path)
}

/// Opens the wallet file at `path` with `passphrase`. A one-slot (`XCRENC01`) file is rewritten
/// in the two-slot form first, so every wallet the apps hold looks the same on disk.
pub fn unlock_and_pair(path: &Path, passphrase: &str) -> io::Result<OpenedWallet> {
    let raw = fs::read(path)?;
    let (opened, converted) = open_and_pair(&raw, passphrase)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    if let Some(file) = converted {
        write_wallet_file(path, &file)?;
    }
    Ok(opened)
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
    let raw = fs::read(path).map_err(|_| "No wallet on this device.".to_owned())?;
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
    let raw = fs::read(path).map_err(|_| "No wallet on this device.".to_owned())?;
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
