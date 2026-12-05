//! Every durable file decision, in a temporary directory, before a node release is signed.
//!
//! Paths stay out of the report. The directory is removed when the probe returns, including
//! when a decision comes out wrong.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use crate::{
    rename_durably, replace_file_durably, sibling_tmp_path, sync_dir, sync_parent_dir, write_synced,
};

fn fail(what: &str) -> Result<(), String> {
    Err(what.to_owned())
}

fn io_fail(what: &str, err: io::Error) -> String {
    format!("xcr-durable-fs {what} ({})", err.kind())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("xcr-durable-fs-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| io_fail("could not make a temp directory", e))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        relax(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn relax(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            relax(&path);
        }
        if let Ok(meta) = fs::metadata(&path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(&path, perms);
            }
        }
    }
}

/// The file-replacement pre-sign report.
pub fn release_probe() -> Result<Vec<String>, String> {
    names()?;
    let scratch = Scratch::new()?;
    let dir = scratch.path();
    synced(dir)?;
    replaced(dir)?;
    renamed(dir)?;
    synced_dir(dir)?;
    Ok(vec![
        "component xcr-durable-fs sibling_tmp write_round_trip replace_no_tmp rename_moves sync_parent_ok".to_owned(),
        "durable.fs truncate failed_rename_keeps failed_tmp_keeps".to_owned(),
    ])
}

fn names() -> Result<(), String> {
    if sibling_tmp_path(Path::new("a/wallet.dat")) != PathBuf::from("a/wallet.dat.tmp") {
        return fail("a temporary name dropped the original extension");
    }
    if sibling_tmp_path(Path::new("x")) != PathBuf::from("x.tmp") {
        return fail("a temporary name did not add .tmp to a bare file");
    }
    if sibling_tmp_path(Path::new("a.b.c")) != PathBuf::from("a.b.c.tmp") {
        return fail("a temporary name replaced the extension instead of adding .tmp");
    }
    if sibling_tmp_path(Path::new("")) != PathBuf::from(".tmp") {
        return fail("a temporary name of an empty path was not .tmp");
    }
    Ok(())
}

fn synced(dir: &Path) -> Result<(), String> {
    let path = dir.join("note.bin");
    write_synced(&path, b"").map_err(|e| io_fail("an empty synced write", e))?;
    if fs::read(&path).map_err(|e| io_fail("reading an empty synced file", e))? != b"" {
        return fail("an empty synced write did not read back");
    }
    write_synced(&path, b"kept").map_err(|e| io_fail("a synced write", e))?;
    if fs::read(&path).map_err(|e| io_fail("reading a synced file", e))? != b"kept" {
        return fail("a synced write did not read back");
    }
    write_synced(&path, b"x").map_err(|e| io_fail("a truncating synced write", e))?;
    if fs::read(&path).map_err(|e| io_fail("reading a truncated synced file", e))? != b"x" {
        return fail("a synced write did not truncate the old bytes");
    }
    if write_synced(dir, b"x").is_ok() {
        return fail("write_synced treated a folder as a file");
    }
    Ok(())
}

fn replaced(dir: &Path) -> Result<(), String> {
    let folder = dir.join("replaced");
    fs::create_dir(&folder).map_err(|e| io_fail("making a replace folder", e))?;
    let path = folder.join("state.bin");
    replace_file_durably(&path, b"created").map_err(|e| io_fail("creating by replace", e))?;
    if fs::read(&path).map_err(|e| io_fail("reading a created file", e))? != b"created" {
        return fail("replace did not create the file");
    }
    if sibling_tmp_path(&path).exists() {
        return fail("replace left a temporary file after creating");
    }

    // The file exists, so the permission-copy branch runs. A read-only attribute is not set:
    // on Windows that attribute is applied before the new bytes are written, and the write is
    // then refused.
    replace_file_durably(&path, b"replaced").map_err(|e| io_fail("replacing a file", e))?;
    if fs::read(&path).map_err(|e| io_fail("reading a replaced file", e))? != b"replaced" {
        return fail("replace did not write the new bytes");
    }
    if sibling_tmp_path(&path).exists() {
        return fail("replace left a temporary file after replacing");
    }

    let names: Vec<_> = fs::read_dir(&folder)
        .map_err(|e| io_fail("listing a replaced folder", e))?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<io::Result<_>>()
        .map_err(|e| io_fail("reading a replaced folder entry", e))?;
    if names != [std::ffi::OsString::from("state.bin")] {
        return fail("replace left another name beside the file");
    }

    let kept = dir.join("keep.bin");
    fs::write(&kept, b"keep").map_err(|e| io_fail("writing a file to keep", e))?;
    fs::create_dir(sibling_tmp_path(&kept)).map_err(|e| io_fail("blocking the temporary name", e))?;
    if replace_file_durably(&kept, b"new").is_ok() {
        return fail("replace succeeded when its temporary name was a folder");
    }
    if fs::read(&kept).map_err(|e| io_fail("reading a file that should have been kept", e))? != b"keep"
    {
        return fail("a failed temporary write changed the old file");
    }
    Ok(())
}

fn renamed(dir: &Path) -> Result<(), String> {
    let from = dir.join("from.bin");
    let to = dir.join("to.bin");
    write_synced(&from, b"moved").map_err(|e| io_fail("writing a file to rename", e))?;
    rename_durably(&from, &to).map_err(|e| io_fail("renaming a synced file", e))?;
    if from.exists() {
        return fail("rename left the source in place");
    }
    if fs::read(&to).map_err(|e| io_fail("reading a renamed file", e))? != b"moved" {
        return fail("rename did not move the synced bytes");
    }

    let kept = dir.join("stay.bin");
    fs::write(&kept, b"stay").map_err(|e| io_fail("writing a rename destination", e))?;
    match rename_durably(&dir.join("missing.tmp"), &kept) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_fail("a missing rename failed unexpectedly", e)),
        Ok(()) => return fail("a missing rename succeeded"),
    }
    if fs::read(&kept).map_err(|e| io_fail("reading an untouched destination", e))? != b"stay" {
        return fail("a failed rename changed the destination");
    }
    Ok(())
}

fn synced_dir(dir: &Path) -> Result<(), String> {
    sync_parent_dir(&dir.join("child")).map_err(|e| io_fail("syncing a temp folder", e))?;
    sync_dir(dir).map_err(|e| io_fail("syncing a temp directory", e))?;
    // A bare name takes the empty-parent arm. On Windows that arm is a no-op.
    sync_parent_dir(Path::new("just-a-name")).map_err(|e| io_fail("syncing a bare name", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
