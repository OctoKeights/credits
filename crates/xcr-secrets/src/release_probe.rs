//! Every local-secret decision that can run without the operator's cookie, before a release.
//!
//! Network seeds are derived from fixed masters. A new master seed is checked for the version
//! mark, then wiped; it is never printed, and two draws are not compared. Files live in one
//! temporary directory, named for this process, and that directory is removed when the probe
//! returns. The process-global admin-cookie path is not set, and the operator's cookie is not
//! opened.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use xcr_consensus::NetworkProfile;

use crate::key_file::{
    self, KEY_FILE_FAMILIES, KeyFileFamily, backup_path, is_newer_format_error, newer_format_error,
    remove_migration_backups, replace_keeping_backup,
};
use crate::network_seed::{NETWORK_SEED_TAG, network_seed};
use crate::owner_only::{
    create_owner_only_dir, ensure_owner_only_dir, is_owner_only, read_owner_only_file,
    write_owner_only_file,
};
use crate::passphrase::ZeroizingPassphrase;
use crate::seed_version::{MOVE_TO_NEW_WALLET_MEMO, SEED_MARK, is_current_seed, new_master_seed};
use crate::{ZeroizingSeed, read_admin_token, wipe_bytes, wipe_vec};

fn fail(what: &str) -> Result<(), String> {
    Err(what.to_owned())
}

fn io_fail(what: &str, err: io::Error) -> String {
    format!("xcr-secrets {what} ({})", err.kind())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("xcr-secrets-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| io_fail("could not make a temp directory", e))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The secrets pre-sign report.
pub fn release_probe() -> Result<Vec<String>, String> {
    networks()?;
    seeds()?;
    key_headers()?;
    backup_widths()?;
    memory()?;
    let scratch = Scratch::new()?;
    files(&scratch.0)?;
    cookies(&scratch.0)?;
    migration(&scratch.0)?;
    Ok(vec![
        "component xcr-secrets networks_differ seed_mark key_file_refuses backup_width owner_only_round_trip".to_owned(),
        "secrets.network stable_three_networks".to_owned(),
        "secrets.seed zero_refused fresh_marked".to_owned(),
        "secrets.key_file current_ok newer_err foreign_none".to_owned(),
        "secrets.owner missing_fails written_private".to_owned(),
    ])
}

fn networks() -> Result<(), String> {
    if NETWORK_SEED_TAG != "XCR.WALLET.NETWORK_SEED.V1" {
        return fail("the network-seed tag changed");
    }
    let master = [0x33u8; 32];
    let other = [0x34u8; 32];
    let main = network_seed(&master, NetworkProfile::Mainnet);
    let test = network_seed(&master, NetworkProfile::TestnetBeta);
    let dev = network_seed(&master, NetworkProfile::LocalDevnet);
    let again = network_seed(&master, NetworkProfile::Mainnet);
    if main != again {
        return fail("a network seed changed when it was derived again");
    }
    if main == test || main == dev || test == dev {
        return fail("two networks produced the same seed");
    }
    if network_seed(&other, NetworkProfile::Mainnet) == main {
        return fail("a different master produced the same mainnet seed");
    }
    Ok(())
}

fn seeds() -> Result<(), String> {
    if SEED_MARK != [0x5e, 0xed] {
        return fail("the seed version mark changed");
    }
    if MOVE_TO_NEW_WALLET_MEMO != "Moved to a new wallet" {
        return fail("the move-to-a-new-wallet memo changed");
    }
    if is_current_seed(&[0u8; 32]) {
        return fail("the all-zero seed was treated as a current seed");
    }
    let mut made = new_master_seed();
    if made.len() != 32 || !is_current_seed(&made) {
        wipe_bytes(&mut made);
        return fail("a new master seed had no version mark");
    }
    wipe_bytes(&mut made);
    if made != [0; 32] {
        return fail("a new master seed could not be wiped");
    }
    Ok(())
}

fn key_headers() -> Result<(), String> {
    for (index, family) in KEY_FILE_FAMILIES.iter().enumerate() {
        let current = family.magic(family.newest);
        if family.version(current.as_bytes()) != Some(family.newest)
            || family.newer_version(current.as_bytes()).is_some()
        {
            return fail("a current key-file header was not the newest readable version");
        }
        if family
            .refuse_newer(Path::new("probe.sealed"), current.as_bytes())
            .is_err()
        {
            return fail("a current key-file header was refused");
        }
        let newer = family.magic(family.newest + 1);
        if family.version(newer.as_bytes()) != Some(family.newest + 1)
            || family.newer_version(newer.as_bytes()) != Some(family.newest + 1)
        {
            return fail("a newer key-file header was not recognised");
        }
        match family.refuse_newer(Path::new("probe.sealed"), newer.as_bytes()) {
            Err(e) if is_newer_format_error(&e) && e.to_string().contains("upgrade") => {}
            Err(_) => return fail("a newer key-file header was not a newer-format error"),
            Ok(()) => return fail("a newer key-file header was accepted"),
        }
        let other = &KEY_FILE_FAMILIES[(index + 1) % KEY_FILE_FAMILIES.len()];
        let foreign = other.magic(other.newest);
        if family.version(foreign.as_bytes()).is_some()
            || family.newer_version(foreign.as_bytes()).is_some()
        {
            return fail("a header of another family was read as this family");
        }
        if family
            .refuse_newer(Path::new("probe.sealed"), foreign.as_bytes())
            .is_err()
        {
            return fail("a header of another family was refused as a newer version");
        }
    }

    let sealed = key_file::SEALED_WALLET;
    if sealed.version(b"XCRENC06rest") != Some(6)
        || sealed.version(b"XCRENC01") != Some(1)
        || sealed.version(b"XCRENC6").is_some()
        || sealed.version(b"XCRENCx6").is_some()
        || sealed.version(b"XCRSEED1").is_some()
    {
        return fail("a sealed-wallet header took the wrong version decision");
    }
    if key_file::PLAIN_WALLET.version(b"XCRSEED1abc") != Some(1) {
        return fail("a plain-wallet header ignored the bytes after its digit");
    }
    if key_file::NODE_IDENTITY.version(b"XCRNKEY2") != Some(2) {
        return fail("a node-identity header did not read its digit");
    }
    let guardian = key_file::GUARDIAN_KEY;
    if guardian.version(b"XCR_GUARDIAN_KEY_V1 3 ab") != Some(1)
        || guardian.version(b"XCR_GUARDIAN_KEY_V12\n") != Some(12)
        || guardian.version(b"XCR_GUARDIAN_KEY_V12").is_none()
        || guardian.version(b"XCR_GUARDIAN_KEY_V").is_some()
        || guardian.version(b"XCR_GUARDIAN_KEY_V1x 3").is_some()
        || guardian.version(b"XCR_GUARDIAN_KEY_V1234567890").is_some()
    {
        return fail("a guardian-key header took the wrong version decision");
    }
    if key_file::WOTS_LEAF_COUNTER
        .version(b"XCR_WOTS_NEXT_LEAF_V1 7\n")
        != Some(1)
    {
        return fail("a leaf-counter header did not read its version");
    }
    let err = newer_format_error(Path::new("probe.sealed"), "wallet file", "XCRENC07");
    if err.kind() != ErrorKind::Unsupported || !is_newer_format_error(&err) {
        return fail("a newer-format error was not unsupported");
    }
    let other = io::Error::new(ErrorKind::NotFound, "missing");
    if is_newer_format_error(&other) {
        return fail("a missing-file error was treated as a newer format");
    }
    Ok(())
}

fn backup_widths() -> Result<(), String> {
    let cases: [(KeyFileFamily, u32, &str); 5] = [
        (key_file::SEALED_WALLET, 3, "probe.dat.v03.bak"),
        (key_file::SEALED_WALLET, 6, "probe.dat.v06.bak"),
        (key_file::PLAIN_WALLET, 1, "probe.dat.v1.bak"),
        (key_file::NODE_IDENTITY, 2, "probe.dat.v2.bak"),
        (key_file::GUARDIAN_KEY, 12, "probe.dat.v12.bak"),
    ];
    for (family, version, expect) in cases {
        let got = backup_path(Path::new("probe.dat"), &family, version);
        if got.file_name().and_then(|n| n.to_str()) != Some(expect) {
            return fail("a backup path did not use the family's digit width");
        }
    }
    let wots = backup_path(Path::new("probe.dat"), &key_file::WOTS_LEAF_COUNTER, 1);
    if wots.file_name().and_then(|n| n.to_str()) != Some("probe.dat.v1.bak") {
        return fail("a text-family backup path padded its version");
    }
    let nameless = backup_path(Path::new(".."), &key_file::SEALED_WALLET, 3);
    if nameless.file_name().and_then(|n| n.to_str()) != Some(".v03.bak") {
        return fail("a backup of a nameless path dropped the version suffix");
    }
    Ok(())
}

fn memory() -> Result<(), String> {
    let mut bytes = [0xa5u8; 4];
    wipe_bytes(&mut bytes);
    if bytes != [0; 4] {
        return fail("wipe_bytes left a byte set");
    }
    wipe_bytes(&mut []);
    let mut buf = Vec::with_capacity(8);
    buf.extend_from_slice(&[1, 2, 3]);
    let cap = buf.capacity();
    wipe_vec(&mut buf);
    if !buf.is_empty() || buf.capacity() != cap {
        return fail("wipe_vec did not empty the buffer, or it reallocated");
    }

    let wrapped = ZeroizingSeed::new([7; 32]);
    if wrapped.as_bytes() != &[7; 32] || wrapped.clone().as_bytes() != &[7; 32] {
        return fail("a seed wrapper changed the bytes");
    }
    drop(wrapped);

    if ZeroizingPassphrase::new("pw\n".into()).as_str() != "pw"
        || ZeroizingPassphrase::new("pw\r\n".into()).as_str() != "pw"
    {
        return fail("a trailing line break was kept");
    }
    if ZeroizingPassphrase::new("pw\n\n".into()).as_str() != "pw\n" {
        return fail("a second trailing line break was removed");
    }
    if ZeroizingPassphrase::new(" pw ".into()).as_str() != " pw " {
        return fail("surrounding spaces were stripped");
    }
    if !ZeroizingPassphrase::new("\n".into()).is_empty()
        || !ZeroizingPassphrase::new(String::new()).is_empty()
    {
        return fail("an empty passphrase was not empty");
    }
    if ZeroizingPassphrase::new("x".into()).is_empty() {
        return fail("a passphrase was treated as empty");
    }
    if ZeroizingPassphrase::from("pw\n").as_str() != "pw\n" {
        return fail("building a passphrase from text stripped a line break");
    }
    let shown = format!("{:?}", ZeroizingPassphrase::from("release-probe-secret"));
    if shown != "ZeroizingPassphrase(<hidden>)" || shown.contains("release-probe-secret") {
        return fail("passphrase debug showed the text");
    }
    Ok(())
}

fn files(dir: &Path) -> Result<(), String> {
    if create_owner_only_dir(Path::new("")).is_err() {
        return fail("an empty folder path was refused");
    }
    if create_owner_only_dir(dir).is_err() {
        return fail("an existing folder was refused");
    }
    let nested = dir.join("a").join("b");
    create_owner_only_dir(&nested).map_err(|e| io_fail("creating a private folder", e))?;
    if !is_owner_only(&nested) || !is_owner_only(&dir.join("a")) {
        return fail("a folder just created was not owner-only");
    }
    ensure_owner_only_dir(&nested).map_err(|e| io_fail("keeping a private folder", e))?;

    let loose = dir.join("loose");
    fs::create_dir(&loose).map_err(|e| io_fail("creating a loose folder", e))?;
    if is_owner_only(&loose) {
        return fail("a folder made by the standard library was already owner-only");
    }
    ensure_owner_only_dir(&loose).map_err(|e| io_fail("closing a loose folder", e))?;
    if !is_owner_only(&loose) {
        return fail("ensure did not make a folder owner-only");
    }

    let not_dir = dir.join("not-a-dir");
    fs::write(&not_dir, b"keep").map_err(|e| io_fail("writing a plain file", e))?;
    if ensure_owner_only_dir(&not_dir).is_ok() {
        return fail("ensure accepted a file as a folder");
    }
    if fs::read(&not_dir).map_err(|e| io_fail("reading a refused file", e))? != b"keep" {
        return fail("ensure changed a file it should have refused");
    }
    if is_owner_only(&not_dir) {
        return fail("a plain file was owner-only");
    }
    match read_owner_only_file(&not_dir) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        Err(e) => return Err(io_fail("a plain file failed unexpectedly", e)),
        Ok(_) => return fail("a plain file was read as a private file"),
    }

    let secret = dir.join("nested").join("secret.bin");
    write_owner_only_file(&secret, b"s3cret").map_err(|e| io_fail("writing a private file", e))?;
    if !is_owner_only(&secret) {
        return fail("a file just written was not owner-only");
    }
    if read_owner_only_file(&secret).map_err(|e| io_fail("reading a private file", e))? != b"s3cret"
    {
        return fail("a private file did not read back");
    }
    write_owner_only_file(&secret, b"next").map_err(|e| io_fail("replacing a private file", e))?;
    if read_owner_only_file(&secret).map_err(|e| io_fail("reading a replaced file", e))? != b"next" {
        return fail("replacing a private file did not read back");
    }
    let empty = dir.join("empty.bin");
    write_owner_only_file(&empty, b"").map_err(|e| io_fail("writing an empty private file", e))?;
    if read_owner_only_file(&empty).map_err(|e| io_fail("reading an empty private file", e))? != b""
    {
        return fail("an empty private file did not read back");
    }

    let missing = dir.join("absent");
    if is_owner_only(&missing) {
        return fail("a missing path was owner-only");
    }
    match read_owner_only_file(&missing) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_fail("a missing file failed unexpectedly", e)),
        Ok(_) => return fail("a missing file was read"),
    }
    match read_owner_only_file(&nested) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        Err(e) => return Err(io_fail("reading a folder failed unexpectedly", e)),
        Ok(_) => return fail("a folder was read as a private file"),
    }
    match write_owner_only_file(&dir.join(".."), b"x") {
        Err(e) if e.kind() == ErrorKind::InvalidInput => {}
        Err(e) => return Err(io_fail("a nameless path failed unexpectedly", e)),
        Ok(()) => return fail("a nameless path was written"),
    }
    Ok(())
}

fn cookies(dir: &Path) -> Result<(), String> {
    let home = dir.join("cookie-home");
    let other = dir.join("cookie-other");
    let first = crate::load_or_create_admin_token(&home)
        .map_err(|e| io_fail("creating a cookie", e))?;
    let reloaded = crate::load_or_create_admin_token(&home)
        .map_err(|e| io_fail("reloading a cookie", e))?;
    if first != reloaded {
        return fail("reloading a cookie changed it");
    }
    let cookie = home.join(crate::ADMIN_COOKIE_FILE);
    if read_admin_token(&home) != Some(first) || read_admin_token(&cookie) != Some(first) {
        return fail("a cookie folder and its file did not read as the same token");
    }
    if !is_owner_only(&cookie) {
        return fail("a cookie just created was not owner-only");
    }
    let second = crate::load_or_create_admin_token(&other)
        .map_err(|e| io_fail("creating a second cookie", e))?;
    let second_raw = read_owner_only_file(&other.join(crate::ADMIN_COOKIE_FILE))
        .map_err(|e| io_fail("reading a second cookie", e))?;
    // 64 hex digits and the trailing newline. The token itself is not compared or printed.
    if second.len() != 32 || second_raw.len() != 65 || read_admin_token(&other) != Some(second) {
        return fail("a second cookie was not a 32-byte token");
    }

    let known = dir.join("zero.cookie");
    let text = format!("  {}\n", "AB".repeat(32));
    write_owner_only_file(&known, text.as_bytes()).map_err(|e| io_fail("writing a known cookie", e))?;
    if read_admin_token(&known) != Some([0xab; 32]) {
        return fail("a private cookie of mixed-case hex did not read back");
    }
    write_owner_only_file(&known, b"gg").map_err(|e| io_fail("writing a bad cookie", e))?;
    if read_admin_token(&known).is_some() {
        return fail("a cookie with a bad digit was accepted");
    }
    write_owner_only_file(&known, &b"ab".repeat(31)).map_err(|e| io_fail("writing a short cookie", e))?;
    if read_admin_token(&known).is_some() {
        return fail("a short cookie was accepted");
    }
    if read_admin_token(&dir.join("no-cookie")).is_some() {
        return fail("a missing cookie was read");
    }

    let loose = dir.join("loose-cookie");
    fs::create_dir(&loose).map_err(|e| io_fail("making a loose cookie folder", e))?;
    let planted = loose.join(crate::ADMIN_COOKIE_FILE);
    fs::write(&planted, format!("{}\n", "cd".repeat(32))).map_err(|e| io_fail("planting a cookie", e))?;
    if read_admin_token(&loose).is_some() {
        return fail("a cookie others can read was accepted");
    }
    let replaced = crate::load_or_create_admin_token(&loose)
        .map_err(|e| io_fail("replacing a loose cookie", e))?;
    let now = fs::read(&planted).map_err(|e| io_fail("reading a replaced cookie", e))?;
    if now == format!("{}\n", "cd".repeat(32)).into_bytes() || !is_owner_only(&planted) {
        return fail("a loose cookie was not replaced with a private one");
    }
    if read_admin_token(&loose) != Some(replaced) {
        return fail("a replaced cookie did not read back");
    }
    Ok(())
}

fn migration(dir: &Path) -> Result<(), String> {
    let path = dir.join("probe.sealed");
    fs::write(&path, b"XCRENC03old bytes").map_err(|e| io_fail("writing an old header", e))?;
    match replace_keeping_backup(&path, &key_file::SEALED_WALLET, b"XCRENC06same", b"XCRENC06new") {
        Err(e) if e.kind() == ErrorKind::InvalidInput => {}
        Err(e) => return Err(io_fail("a current header failed unexpectedly", e)),
        Ok(_) => return fail("a current header was migrated"),
    }
    if fs::read(&path).map_err(|e| io_fail("reading an unmigrated file", e))? != b"XCRENC03old bytes"
    {
        return fail("refusing a current header changed the file");
    }
    match replace_keeping_backup(&path, &key_file::SEALED_WALLET, b"XCRENC03other", b"XCRENC06new")
    {
        Err(e) if e.kind() == ErrorKind::Interrupted => {}
        Err(e) => return Err(io_fail("a changed file failed unexpectedly", e)),
        Ok(_) => return fail("a file that changed during the open was overwritten"),
    }
    if fs::read(&path).map_err(|e| io_fail("reading a changed file", e))? != b"XCRENC03old bytes" {
        return fail("a changed file was not left as it was");
    }

    let backup = replace_keeping_backup(
        &path,
        &key_file::SEALED_WALLET,
        b"XCRENC03old bytes",
        b"XCRENC06new",
    )
    .map_err(|e| io_fail("migrating an older header", e))?;
    let expect = backup_path(&path, &key_file::SEALED_WALLET, 3);
    if backup != expect {
        return fail("the migration backup did not use the family's digit width");
    }
    if fs::read(&backup).map_err(|e| io_fail("reading a backup", e))? != b"XCRENC03old bytes" {
        return fail("the migration backup did not keep the old bytes");
    }
    if fs::read(&path).map_err(|e| io_fail("reading a migrated file", e))? != b"XCRENC06new" {
        return fail("the migration did not write the new bytes");
    }
    if !is_owner_only(&backup) || !is_owner_only(&path) {
        return fail("a migrated file or its backup was not owner-only");
    }

    fs::write(dir.join("probe.sealed.vx.bak"), b"h").map_err(|e| io_fail("writing an unrelated backup", e))?;
    fs::write(dir.join("other.sealed.v03.bak"), b"h").map_err(|e| io_fail("writing another family's backup", e))?;
    fs::create_dir(dir.join("probe.sealed.v07.bak")).map_err(|e| io_fail("making a backup folder", e))?;
    let removed = remove_migration_backups(&path).map_err(|e| io_fail("removing backups", e))?;
    if removed != 1 || backup.exists() {
        return fail("migration cleanup did not remove exactly the old backup");
    }
    if !dir.join("probe.sealed.vx.bak").exists()
        || !dir.join("other.sealed.v03.bak").exists()
        || !dir.join("probe.sealed.v07.bak").is_dir()
    {
        return fail("migration cleanup removed a file that was not a backup");
    }
    let again = remove_migration_backups(&path).map_err(|e| io_fail("removing backups again", e))?;
    if again != 0 {
        return fail("migration cleanup removed a file on the second pass");
    }
    if remove_migration_backups(Path::new("")).map_err(|e| io_fail("a nameless cleanup", e))? != 0 {
        return fail("cleanup of a nameless path removed a file");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
