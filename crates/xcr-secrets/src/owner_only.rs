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

//! Files and folders that only the current OS user can open, for local secrets: the node's
//! admin cookie, and any other secret a Credits program keeps in a file.
//!
//! - [`write_owner_only_file`] writes a secret so that it is private from the moment the file
//!   exists, and replaces whatever was at the path (a link included) instead of writing into it.
//! - [`read_owner_only_file`] reads a secret only if the file is still private: a regular file,
//!   not reached through a link, owned by this user, and open to no one else.
//! - [`create_owner_only_dir`] and [`ensure_owner_only_dir`] make folders the same way.
//! - [`is_owner_only`] answers the question for any file or folder.
//!
//! **Unix:** private means mode `0600` (folders `0700`), set in the system call that creates
//! the file, and owned by this process's effective user.
//!
//! **Windows:** private means a *protected* access-control list (one that inherits nothing from
//! the folder above) that grants access to this user and to `SYSTEM` (the operating system
//! itself, which can read every file anyway) and to no one else, with this user as the owner.
//! Files and folders are created with that list in the call that creates them
//! (`CreateFileW` / `CreateDirectoryW`), so there is no moment when the folder's inherited
//! permissions apply. The standard library cannot do this, so the few Windows calls it takes
//! live in one small module, the only place in this crate allowed to use `unsafe`.
//!
//! On any other platform nothing counts as private: secrets are written, but never read back.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_acl;

fn refuse(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} {why}", path.display()),
    )
}

/// The folder that holds `path` (the current folder for a bare file name).
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Creates `dir` and any missing parents. Every folder this creates is private to this user
/// from the moment it exists; folders that already exist are left as they are.
pub fn create_owner_only_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent() {
            create_owner_only_dir(parent)?;
        }
        match windows_acl::create_dir(dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
            done => done,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir_all(dir)
    }
}

/// Makes sure `dir` is a folder only this user can use, creating it if need be: a real folder
/// (not a link), owned by this user, open to no one else. A folder this user owns that others
/// can use is closed to them first; any other folder is refused.
///
/// Use it for a folder with a predictable name, where someone else could have made it first and
/// waited for a secret to be written into it.
pub fn ensure_owner_only_dir(dir: &Path) -> io::Result<()> {
    create_owner_only_dir(dir)?;
    if !fs::symlink_metadata(dir)?.file_type().is_dir() {
        return Err(refuse(dir, "is not a directory"));
    }
    if is_owner_only(dir) {
        return Ok(());
    }
    restrict_own_dir(dir)?;
    if !is_owner_only(dir) {
        return Err(refuse(dir, "is open to other users"));
    }
    Ok(())
}

/// Closes the folder `dir` to everyone but this user, if this user owns it. Only the owner can
/// change who may use a folder, so this fails for a folder someone else made open to us.
#[cfg(unix)]
fn restrict_own_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if fs::symlink_metadata(dir)?.uid() != current_uid()? {
        return Err(refuse(dir, "belongs to another user"));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(windows)]
fn restrict_own_dir(dir: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let handle = OpenOptions::new()
        .access_mode(
            windows_acl::FILE_READ_ATTRIBUTES
                | windows_acl::READ_CONTROL
                | windows_acl::WRITE_DAC
                | windows_acl::WRITE_OWNER,
        )
        .custom_flags(
            windows_acl::FILE_FLAG_BACKUP_SEMANTICS | windows_acl::FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .open(dir)?;
    if !handle.metadata()?.file_type().is_dir() {
        return Err(refuse(dir, "is not a directory"));
    }
    if !windows_acl::is_ours(&handle)? {
        return Err(refuse(dir, "belongs to another user"));
    }
    windows_acl::protect_dir(&handle)
}

#[cfg(not(any(unix, windows)))]
fn restrict_own_dir(dir: &Path) -> io::Result<()> {
    Err(refuse(dir, "cannot be made private on this platform"))
}

/// Writes `contents` to `path` so that the secret is never readable by another user, not even
/// for a moment, and never lands in a file someone else prepared.
///
/// Missing folders are created private ([`create_owner_only_dir`]). The bytes go into a new
/// file beside `path`, created exclusively and private in the call that creates it (`0600` on
/// Unix, a protected owner-only access-control list on Windows), which is then renamed over
/// `path` and the folder synced ([`xcr_durable_fs::rename_durably`]). Creating exclusively means
/// an existing file is never opened, so nothing written here can end up in a file another user
/// owns or holds open, or behind a link they planted; the rename replaces whatever was at
/// `path` (a link included) instead of writing through it. A reader sees the old file or the
/// complete new one, never a part.
pub fn write_owner_only_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = parent_of(path);
    create_owner_only_dir(dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let mut nonce = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{:016x}.tmp", u64::from_le_bytes(nonce)));
    let tmp = dir.join(tmp_name);

    let mut f = create_new_owner_only_file(&tmp)?;
    let written = (|| {
        f.write_all(contents)?;
        f.sync_all()?;
        drop(f);
        xcr_durable_fs::rename_durably(&tmp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// Creates the new file `path`, failing if anything is already there, private from the start.
#[cfg(unix)]
fn create_new_owner_only_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // The mode given at creation is reduced by the umask, never widened; this makes it exactly
    // 0600 whatever the umask, before any byte is written.
    if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(f)
}

#[cfg(windows)]
fn create_new_owner_only_file(path: &Path) -> io::Result<File> {
    windows_acl::create_new_file(path)
}

#[cfg(not(any(unix, windows)))]
fn create_new_owner_only_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

/// Reads the file at `path` only if it is private: a regular file reached without following a
/// link, owned by this user and open to no one else (see the module documentation). Anything
/// else is refused with [`io::ErrorKind::PermissionDenied`]: a secret others could read may
/// already be known to them, and one in a file someone else controls may be theirs.
///
/// The checks are made on the file actually opened, not on the path before opening it, so the
/// file cannot be swapped between the check and the read.
pub fn read_owner_only_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut f = open_private_file(path)?;
    let mut out = Vec::new();
    f.read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(unix)]
fn open_private_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let seen = fs::symlink_metadata(path)?;
    if !seen.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    let f = File::open(path)?;
    let opened = f.metadata()?;
    // The path named a regular file a moment ago; this is that same file, not a link or another
    // file put in its place since.
    if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
        return Err(refuse(path, "changed while it was being opened"));
    }
    if opened.uid() != current_uid()? {
        return Err(refuse(path, "belongs to another user"));
    }
    if opened.permissions().mode() & 0o077 != 0 {
        return Err(refuse(path, "is open to other users"));
    }
    Ok(f)
}

#[cfg(windows)]
fn open_private_file(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Opens a link itself rather than what it points to, so it is seen and refused below.
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(windows_acl::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(refuse(path, "is not a regular file"));
    }
    if !windows_acl::is_owner_only(&f)? {
        return Err(refuse(
            path,
            "is open to other users or belongs to another user",
        ));
    }
    Ok(f)
}

#[cfg(not(any(unix, windows)))]
fn open_private_file(path: &Path) -> io::Result<File> {
    Err(refuse(
        path,
        "cannot be checked for privacy on this platform",
    ))
}

/// `true` if `path` is a regular file or a folder, not a link, owned by this user and open to
/// no one else (see the module documentation). `false` if it is not, or cannot be checked.
pub fn is_owner_only(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let kind = meta.file_type();
    if !(kind.is_file() || kind.is_dir()) {
        return false;
    }
    meta_is_owner_only(path, &meta).unwrap_or(false)
}

#[cfg(unix)]
fn meta_is_owner_only(_path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    Ok(meta.uid() == current_uid()? && meta.permissions().mode() & 0o077 == 0)
}

#[cfg(windows)]
fn meta_is_owner_only(path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut flags = windows_acl::FILE_FLAG_OPEN_REPARSE_POINT;
    if meta.is_dir() {
        flags |= windows_acl::FILE_FLAG_BACKUP_SEMANTICS;
    }
    let f = OpenOptions::new()
        .access_mode(windows_acl::FILE_READ_ATTRIBUTES | windows_acl::READ_CONTROL)
        .custom_flags(flags)
        .open(path)?;
    let kind = f.metadata()?.file_type();
    if !(kind.is_file() || kind.is_dir()) {
        return Ok(false);
    }
    windows_acl::is_owner_only(&f)
}

#[cfg(not(any(unix, windows)))]
fn meta_is_owner_only(_path: &Path, _meta: &fs::Metadata) -> io::Result<bool> {
    Ok(false)
}

/// This process's effective user id. The standard library has no call for it, but a pipe is
/// owned by the user who creates it, and its owner can be read like a file's.
#[cfg(unix)]
fn current_uid() -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let (reader, _writer) = io::pipe()?;
    Ok(File::from(std::os::fd::OwnedFd::from(reader))
        .metadata()?
        .uid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_owner_only_{name}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A plain file as the standard library writes it: on Unix opened to everyone for reading,
    /// whatever the umask; on Windows with the permissions it inherits from its folder.
    fn plain_file(path: &Path, contents: &[u8]) {
        fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[test]
    fn a_written_secret_is_private_and_reads_back() {
        let dir = scratch("write");
        let path = dir.join("nested").join("deeper").join("secret.token");
        write_owner_only_file(&path, b"s3cret").unwrap();
        assert!(is_owner_only(&path));
        assert!(is_owner_only(path.parent().unwrap()));
        assert!(is_owner_only(&dir.join("nested")));
        assert_eq!(read_owner_only_file(&path).unwrap(), b"s3cret");
        // Replacing it keeps it private and leaves nothing else behind.
        write_owner_only_file(&path, b"next").unwrap();
        assert_eq!(read_owner_only_file(&path).unwrap(), b"next");
        let names: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("secret.token")]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_others_can_open_is_not_read() {
        let dir = scratch("open");
        let path = dir.join("secret.token");
        plain_file(&path, b"known to others");
        assert!(!is_owner_only(&path));
        let err = read_owner_only_file(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // Writing replaces it with a private file.
        write_owner_only_file(&path, b"fresh").unwrap();
        assert_eq!(read_owner_only_file(&path).unwrap(), b"fresh");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_this_user_owns_is_closed_to_others() {
        let dir = scratch("dir");
        let loose = dir.join("loose");
        fs::create_dir(&loose).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
        }
        assert!(!is_owner_only(&loose));
        ensure_owner_only_dir(&loose).unwrap();
        assert!(is_owner_only(&loose));

        let fresh = dir.join("fresh");
        ensure_owner_only_dir(&fresh).unwrap();
        assert!(is_owner_only(&fresh));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_never_followed() {
        let dir = scratch("link");
        let target = dir.join("target");
        write_owner_only_file(&target, b"private").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!is_owner_only(&link));
        assert!(read_owner_only_file(&link).is_err());

        let real_dir = dir.join("real");
        ensure_owner_only_dir(&real_dir).unwrap();
        let dir_link = dir.join("dir_link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        assert!(ensure_owner_only_dir(&dir_link).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn the_current_user_owns_what_it_creates() {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("uid");
        let path = dir.join("mine");
        fs::write(&path, b"x").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().uid(), current_uid().unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    /// `unsafe` is denied in this crate, and allowed only on the Windows module and on `wipe`
    /// (volatile writes): nothing else may use it, and only their declarations say so.
    #[test]
    fn unsafe_code_stays_in_the_windows_and_wipe_modules() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![src.clone()];
        let mut seen = 0;
        while let Some(path) = files.pop() {
            if path.is_dir() {
                files.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            let name = path.file_name().unwrap().to_str().unwrap();
            seen += 1;
            let allows = text.matches("allow(unsafe_code)").count();
            match name {
                "owner_only.rs" => {
                    assert_eq!(allows, 2, "the module declaration (and this test) only")
                }
                "lib.rs" => assert_eq!(allows, 1, "the `wipe` module declaration only"),
                _ => assert_eq!(allows, 0, "{name} allows unsafe code"),
            }
            if name == "wipe.rs" {
                // One volatile write, and one read in its test.
                assert_eq!(text.matches(concat!("unsafe", " {")).count(), 2);
                assert!(!text.contains(concat!("unsafe", " extern")));
            } else if name != "windows_acl.rs" {
                assert!(!text.contains(concat!("unsafe", " {")), "{name} has unsafe");
                assert!(!text.contains(concat!("unsafe", " extern")), "{name}");
            }
        }
        assert!(seen > 3);
        let manifest =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
        assert!(manifest.contains("unsafe_code = \"deny\""));
    }
}
