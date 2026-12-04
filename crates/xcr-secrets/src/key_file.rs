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

//! Versioned headers for the files that hold keys, and the rules for reading, migrating and
//! never overwriting them (`docs/SECURITY.md`, "Wallet file versions").
//!
//! Every file that holds a key or a key's state starts with a magic that names its family and
//! its format version: the family's ASCII name, then the version in decimal ([`KeyFileFamily`]).
//! Wallet files are `XCRSEED1` (plain) or `XCRENC01`..`XCRENC06` (sealed); the node's identity is
//! `XCRNKEY1`; a guardian key file and a WOTS+ leaf counter are text files whose first word is
//! `XCR_GUARDIAN_KEY_V1` or `XCR_WOTS_NEXT_LEAF_V1`.
//!
//! The rules every reader follows:
//!
//! 1. **A format never changes in place.** Any change to what a version's bytes mean gets a new
//!    version number, and every version ever written stays readable. The fixture files in
//!    `crates/xcr-sdk/tests/vectors/wallet_files/` hold one wallet file of each version, and a
//!    test fails if the current version's serialisation changes.
//! 2. **A newer version is refused, never written over.** A file whose version is above the
//!    newest this build knows ([`KeyFileFamily::newer_version`]) gets [`newer_format_error`]
//!    (kind [`io::ErrorKind::Unsupported`]): the user is told to upgrade, and the file is left as
//!    it is, never truncated, replaced or "repaired".
//! 3. **An older version is migrated only after it opened.** Once the old file has been read and
//!    decrypted, [`replace_keeping_backup`] keeps its bytes beside it as `<name>.v<old>.bak`
//!    (owner-only) and then writes the current version atomically (temporary file, `fsync`,
//!    rename, folder `fsync`). The copy stays until the migrated file next opens successfully,
//!    when [`remove_migration_backups`] deletes it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::owner_only::write_owner_only_file;

/// One family of key files: the magic's name and how its version is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFileFamily {
    /// The magic before the version, e.g. `XCRENC`.
    pub name: &'static str,
    /// How many decimal digits the version takes in a binary header (`2` for `XCRENC06`), or `0`
    /// for a text file, whose version runs to the first space or line end
    /// (`XCR_GUARDIAN_KEY_V1 ...`).
    pub digits: usize,
    /// The newest version this build reads and writes.
    pub newest: u32,
    /// What the file is, for messages ("wallet file").
    pub what: &'static str,
}

/// Plain wallet file: `XCRSEED1` + the 32-byte master seed.
pub const PLAIN_WALLET: KeyFileFamily = KeyFileFamily {
    name: "XCRSEED",
    digits: 1,
    newest: 1,
    what: "wallet file",
};

/// Passphrase-sealed wallet file: `XCRENC01`..`XCRENC06` (`xcr_sdk::keystore`, `xcr_sdk::duress`).
pub const SEALED_WALLET: KeyFileFamily = KeyFileFamily {
    name: "XCRENC",
    digits: 2,
    newest: 6,
    what: "wallet file",
};

/// The node's peer and validator identity, `node_identity.bin`: `XCRNKEY1` + 32-byte seed.
pub const NODE_IDENTITY: KeyFileFamily = KeyFileFamily {
    name: "XCRNKEY",
    digits: 1,
    newest: 1,
    what: "node identity file",
};

/// A device's guardian key, `guardian-key.txt` (`xcr_sdk::guardian_keys`).
pub const GUARDIAN_KEY: KeyFileFamily = KeyFileFamily {
    name: "XCR_GUARDIAN_KEY_V",
    digits: 0,
    newest: 1,
    what: "guardian key file",
};

/// A WOTS+ guardian key's next-unused-leaf counter, `wots-<root>.leaf`
/// (`xcr_sdk::wots_leaf_store`).
pub const WOTS_LEAF_COUNTER: KeyFileFamily = KeyFileFamily {
    name: "XCR_WOTS_NEXT_LEAF_V",
    digits: 0,
    newest: 1,
    what: "guardian key usage record",
};

/// Every key-file family, for checks that must cover them all.
pub const KEY_FILE_FAMILIES: [KeyFileFamily; 5] = [
    PLAIN_WALLET,
    SEALED_WALLET,
    NODE_IDENTITY,
    GUARDIAN_KEY,
    WOTS_LEAF_COUNTER,
];

impl KeyFileFamily {
    /// The version in `raw`'s header, if it starts with this family's magic. `None` for any
    /// other file.
    pub fn version(&self, raw: &[u8]) -> Option<u32> {
        let rest = raw.strip_prefix(self.name.as_bytes())?;
        let digits = if self.digits == 0 {
            let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            match rest.get(n) {
                None => &rest[..n],
                Some(b) if b.is_ascii_whitespace() => &rest[..n],
                Some(_) => return None,
            }
        } else {
            rest.get(..self.digits)?
        };
        if digits.is_empty() || digits.len() > 9 || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse().ok()
    }

    /// `Some(version)` when `raw` is this family's file in a version newer than this build
    /// reads ([`Self::newest`]).
    pub fn newer_version(&self, raw: &[u8]) -> Option<u32> {
        self.version(raw).filter(|v| *v > self.newest)
    }

    /// The magic of `version`: `XCRENC06`, `XCR_GUARDIAN_KEY_V1`.
    pub fn magic(&self, version: u32) -> String {
        format!("{}{:0width$}", self.name, version, width = self.digits)
    }

    /// [`newer_format_error`] when `raw`, read from `path`, is from a newer version.
    pub fn refuse_newer(&self, path: &Path, raw: &[u8]) -> io::Result<()> {
        match self.newer_version(raw) {
            Some(v) => Err(newer_format_error(path, self.what, &self.magic(v))),
            None => Ok(()),
        }
    }
}

/// The error for a key file written by a newer version of Credits: kind
/// [`io::ErrorKind::Unsupported`], telling the user to upgrade. The file is never changed.
pub fn newer_format_error(path: &Path, what: &str, magic: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{} is a {what} written by a newer version of Credits (format {magic}). This version cannot read it and has left it as it is: upgrade Credits instead",
            path.display()
        ),
    )
}

/// `true` for [`newer_format_error`]: a caller that would otherwise replace an unreadable file
/// must stop instead.
pub fn is_newer_format_error(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
}

/// Where [`replace_keeping_backup`] keeps the old file: `<name>.v<old version>.bak` beside it,
/// with the version as its magic writes it (`wallet.dat.v03.bak`).
pub fn backup_path(path: &Path, family: &KeyFileFamily, old_version: u32) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".v{:0width$}.bak",
        old_version,
        width = family.digits
    ));
    path.with_file_name(name)
}

/// Migrates the key file at `path` from `old` (its bytes, which the caller has just opened and
/// decrypted) to `new` (the same keys in the current version), keeping `old` as a backup.
///
/// 1. `path` is read again; if it no longer holds `old`, nothing is written.
/// 2. `old` is written, owner-only, to [`backup_path`].
/// 3. `new` is written over `path` owner-only and atomically ([`write_owner_only_file`]: a
///    temporary file, `fsync`, rename, folder `fsync`), and read back.
///
/// Returns the backup's path. `old` must be a version of `family` older than its newest.
pub fn replace_keeping_backup(
    path: &Path,
    family: &KeyFileFamily,
    old: &[u8],
    new: &[u8],
) -> io::Result<PathBuf> {
    let old_version = family
        .version(old)
        .filter(|v| *v < family.newest)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not an older {} version", path.display(), family.what),
            )
        })?;
    if fs::read(path)? != old {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            format!(
                "{} changed while it was being opened; it was left as it is",
                path.display()
            ),
        ));
    }
    let backup = backup_path(path, family, old_version);
    write_owner_only_file(&backup, old)?;
    write_owner_only_file(path, new)?;
    if fs::read(path)? != new {
        return Err(io::Error::other(format!(
            "{} did not read back as written; the previous file is kept at {}",
            path.display(),
            backup.display()
        )));
    }
    Ok(backup)
}

/// Deletes the migration backups (`<name>.v<digits>.bak`) beside `path`. Call it only after the
/// file at `path` has opened successfully in the current version. Returns how many it removed.
pub fn remove_migration_backups(path: &Path) -> io::Result<usize> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(0);
    };
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let prefix = format!("{name}.v");
    let mut removed = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(rest) = file_name
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix))
            .and_then(|r| r.strip_suffix(".bak"))
        else {
            continue;
        };
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    if removed > 0 {
        xcr_durable_fs::sync_dir(dir)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_only::is_owner_only;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_key_file_{name}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_version_is_read_from_the_magic() {
        assert_eq!(SEALED_WALLET.version(b"XCRENC06rest"), Some(6));
        assert_eq!(SEALED_WALLET.version(b"XCRENC01"), Some(1));
        assert_eq!(SEALED_WALLET.version(b"XCRENC6"), None);
        assert_eq!(SEALED_WALLET.version(b"XCRENCx6"), None);
        assert_eq!(SEALED_WALLET.version(b"XCRSEED1"), None);
        assert_eq!(PLAIN_WALLET.version(b"XCRSEED1abc"), Some(1));
        assert_eq!(NODE_IDENTITY.version(b"XCRNKEY2"), Some(2));
        assert_eq!(GUARDIAN_KEY.version(b"XCR_GUARDIAN_KEY_V1 3 ab"), Some(1));
        assert_eq!(GUARDIAN_KEY.version(b"XCR_GUARDIAN_KEY_V12\n"), Some(12));
        assert_eq!(GUARDIAN_KEY.version(b"XCR_GUARDIAN_KEY_V"), None);
        assert_eq!(GUARDIAN_KEY.version(b"XCR_GUARDIAN_KEY_V1x 3"), None);
        assert_eq!(
            WOTS_LEAF_COUNTER.version(b"XCR_WOTS_NEXT_LEAF_V1 7\n"),
            Some(1)
        );
        for f in KEY_FILE_FAMILIES {
            let m = f.magic(f.newest);
            assert_eq!(f.version(m.as_bytes()), Some(f.newest), "{m}");
            assert_eq!(f.newer_version(m.as_bytes()), None, "{m}");
            let next = f.magic(f.newest + 1);
            assert_eq!(
                f.newer_version(next.as_bytes()),
                Some(f.newest + 1),
                "{next}"
            );
        }
        assert_eq!(SEALED_WALLET.magic(6), "XCRENC06");
    }

    #[test]
    fn a_newer_version_is_refused_with_an_upgrade_message() {
        let p = Path::new("my.wallet");
        assert!(SEALED_WALLET.refuse_newer(p, b"XCRENC06").is_ok());
        assert!(SEALED_WALLET.refuse_newer(p, b"anything else").is_ok());
        let e = SEALED_WALLET.refuse_newer(p, b"XCRENC07....").unwrap_err();
        assert!(is_newer_format_error(&e));
        let msg = e.to_string();
        assert!(
            msg.contains("newer version") && msg.contains("XCRENC07"),
            "{msg}"
        );
        assert!(msg.contains("upgrade"), "{msg}");
    }

    #[test]
    fn a_migration_keeps_the_old_file_until_the_next_open() {
        let dir = scratch("migrate");
        let path = dir.join("my.wallet");
        fs::write(&path, b"XCRENC03old bytes").unwrap();
        // A file that changed after it was opened is left alone.
        assert_eq!(
            replace_keeping_backup(&path, &SEALED_WALLET, b"XCRENC03other", b"XCRENC06")
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        // Only an older version migrates.
        assert!(replace_keeping_backup(&path, &SEALED_WALLET, b"XCRENC06", b"XCRENC06").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"XCRENC03old bytes");

        let backup =
            replace_keeping_backup(&path, &SEALED_WALLET, b"XCRENC03old bytes", b"XCRENC06new")
                .unwrap();
        assert_eq!(backup, dir.join("my.wallet.v03.bak"));
        assert_eq!(fs::read(&backup).unwrap(), b"XCRENC03old bytes");
        assert_eq!(fs::read(&path).unwrap(), b"XCRENC06new");
        #[cfg(any(unix, windows))]
        assert!(is_owner_only(&backup) && is_owner_only(&path));

        // Other files beside it are never touched.
        fs::write(dir.join("my.wallet.history"), b"h").unwrap();
        fs::write(dir.join("my.wallet.vx.bak"), b"h").unwrap();
        fs::write(dir.join("other.wallet.v03.bak"), b"h").unwrap();
        assert_eq!(remove_migration_backups(&path).unwrap(), 1);
        assert!(!backup.exists());
        assert!(dir.join("my.wallet.history").exists());
        assert!(dir.join("my.wallet.vx.bak").exists());
        assert!(dir.join("other.wallet.v03.bak").exists());
        assert_eq!(remove_migration_backups(&path).unwrap(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
