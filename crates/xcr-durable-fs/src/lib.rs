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

//! Crash-safe file replacement (`xcr-durable-fs`).
//!
//! Replacing a file safely takes four steps: write the new contents to a temporary file beside
//! it, `fsync` that file, rename it over the old one, and `fsync` the folder that holds both.
//! The rename alone is atomic but not durable: until the folder's own entry reaches the disk, a
//! power cut can bring back the old file, or on some file systems leave neither. Every node and
//! wallet file that is replaced through a temporary file goes through this crate, so none of
//! them forgets the last step.
//!
//! **Windows:** the standard library cannot open a folder to `fsync` it (that needs
//! `FILE_FLAG_BACKUP_SEMANTICS`), so there the folder step is skipped. NTFS journals the rename
//! itself as metadata, which is the closest the platform offers without `unsafe` FFI.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Writes `bytes` to `path` (created, or truncated if it exists) and `fsync`s it before
/// returning, so a rename that follows never publishes a file whose contents are not yet on
/// disk.
pub fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Renames `from` over `to`, then makes the rename itself durable by `fsync`ing the folder
/// that holds `to` ([`sync_parent_dir`]).
///
/// `from` must already be `fsync`ed (see [`write_synced`]); this function only makes the
/// folder entry durable. If the rename fails, nothing has changed. If it succeeds but the folder
/// cannot be synced, the error is returned even though the new file is already in place, so the
/// caller learns that it may not survive a power cut.
///
/// On Windows the folder step is skipped: the standard library has no way to `fsync` a folder.
pub fn rename_durably(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    sync_parent_dir(to)
}

/// Replaces `path` with `bytes` crash-safely: writes `<path>.tmp`, `fsync`s it, renames it over
/// `path` and `fsync`s the folder. After a crash, `path` holds either the old contents or the
/// new ones, never a mix. If writing the temporary file fails, it is removed.
///
/// If `path` already exists, the new file gets its permissions before any byte is written, so
/// a file its owner restricted (say to `0600`) is not widened by being replaced.
pub fn replace_file_durably(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = sibling_tmp_path(path);
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        if let Ok(old) = fs::metadata(path) {
            f.set_permissions(old.permissions())?;
        }
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    rename_durably(&tmp, path)
}

/// `<path>.tmp`: the whole file name with `.tmp` added, so two files that differ only in their
/// extension never share a temporary file.
pub fn sibling_tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

/// `fsync`s the folder that holds `path` (the current folder for a bare file name), so that a
/// rename into it, or a file just created in it, survives a power cut.
///
/// Some file systems cannot sync a folder and say so with `EINVAL` or `ENOTSUP`; there nothing
/// more can be done, and this returns `Ok`. Any other failure is returned.
///
/// A no-op on Windows, where the standard library cannot open a folder to sync it.
pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    sync_dir(parent)
}

/// `fsync`s the folder `dir` itself. See [`sync_parent_dir`].
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        match fs::File::open(dir).and_then(|d| d.sync_all()) {
            Ok(()) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-durable-fs-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn replace_writes_new_contents_and_leaves_no_temporary_file() {
        let dir = scratch("replace");
        let path = dir.join("state.bin");
        fs::write(&path, b"old").unwrap();
        replace_file_durably(&path, b"new contents").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new contents");
        assert!(!sibling_tmp_path(&path).exists());
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("state.bin")]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn replace_creates_a_file_that_did_not_exist() {
        let dir = scratch("create");
        let path = dir.join("fresh.dat");
        replace_file_durably(&path, b"x").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"x");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_rename_leaves_the_destination_untouched() {
        let dir = scratch("failed");
        let dst = dir.join("keep.bin");
        fs::write(&dst, b"keep").unwrap();
        let err = rename_durably(&dir.join("missing.tmp"), &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&dst).unwrap(), b"keep");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_temporary_write_is_reported_and_the_old_file_kept() {
        let dir = scratch("tmpfail");
        let path = dir.join("keep.bin");
        fs::write(&path, b"keep").unwrap();
        // A folder where the temporary file should go makes the write fail.
        fs::create_dir(sibling_tmp_path(&path)).unwrap();
        assert!(replace_file_durably(&path, b"new").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replacing_keeps_the_old_files_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("perms");
        let path = dir.join("wallet.dat");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        replace_file_durably(&path, b"new").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn temporary_names_keep_the_whole_file_name() {
        assert_eq!(
            sibling_tmp_path(Path::new("a/wallet.dat")),
            PathBuf::from("a/wallet.dat.tmp")
        );
        assert_eq!(sibling_tmp_path(Path::new("x")), PathBuf::from("x.tmp"));
    }

    #[test]
    fn syncing_the_folder_of_a_bare_name_or_a_real_folder_succeeds() {
        sync_parent_dir(Path::new("just-a-name")).unwrap();
        let dir = scratch("sync");
        sync_parent_dir(&dir.join("child")).unwrap();
        sync_dir(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn syncing_a_missing_folder_is_an_error() {
        let dir = scratch("missing");
        let gone = dir.join("gone");
        assert_eq!(
            sync_parent_dir(&gone.join("f")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

mod release_probe;

pub use release_probe::release_probe;
