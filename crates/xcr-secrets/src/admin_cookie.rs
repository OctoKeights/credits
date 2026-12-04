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

//! Per-node 256-bit loopback operator authentication cookie (`<data_dir>/admin.cookie`).
//!
//! Protects local daemon lifecycle and genesis/release-seeding RPCs (`ShutdownDaemon`,
//! `UnlockMainnetGenesis`, `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`) so that another
//! unprivileged OS user or sandboxed process sharing `127.0.0.1` cannot shut down or mutate a
//! running `xcr-node` without filesystem read access to the node owner's `admin.cookie`.
//!
//! On Unix the cookie is created owner-only (`0600`) in the same system call that creates the
//! file, and the per-user runtime copies live in a directory that is checked to be this user's
//! own. On Windows no access-control list is set: the file has whatever its directory gives it,
//! which is private under `%LOCALAPPDATA%` and under a user's profile, and is not private in a
//! data directory other users can read.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::ZeroizingSeed;

/// File name written inside a node's `--data-dir`.
pub const ADMIN_COOKIE_FILE: &str = "admin.cookie";

/// Environment variable overriding the admin cookie file path (or raw 64-hex token).
pub const ADMIN_COOKIE_ENV: &str = "XCR_ADMIN_COOKIE";

static LOCAL_ADMIN_TOKENS: OnceLock<Mutex<BTreeMap<u16, ZeroizingSeed>>> = OnceLock::new();
static EXPLICIT_ADMIN_COOKIE_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

fn local_tokens() -> &'static Mutex<BTreeMap<u16, ZeroizingSeed>> {
    LOCAL_ADMIN_TOKENS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn explicit_cookie_slot() -> &'static Mutex<Option<PathBuf>> {
    EXPLICIT_ADMIN_COOKIE_PATH.get_or_init(|| Mutex::new(None))
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let raw = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(raw[2 * i])?;
        let lo = hex_nibble(raw[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(65);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s.push('\n');
    s
}

/// Writes `contents` to `path` so that the secret is never readable by another user, not even
/// for a moment, and never lands in a file someone else prepared.
///
/// The bytes go into a new file beside `path`, created with `O_EXCL` and mode `0600` in one
/// system call, and that file is then renamed over `path`. Creating exclusively means an
/// existing file is never opened, so nothing written here can end up in a file another user
/// owns or holds open, or behind a symbolic link they planted; the rename replaces whatever
/// was at `path` (a link included) instead of writing through it. A reader sees the old file
/// or the complete new one, never a part.
fn write_owner_only_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    create_dir_owner_only(dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "cookie path has no name"))?;
    let mut nonce = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce);
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{:016x}.tmp", u64::from_le_bytes(nonce)));
    let tmp = dir.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let written = (|| {
        #[cfg(unix)]
        {
            // The mode given at creation is reduced by the umask, never widened; this makes it
            // exactly 0600 whatever the umask, before any byte of the secret is written.
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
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

/// Creates `dir` and any missing parents; on Unix the directories it creates are `0700`.
fn create_dir_owner_only(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Makes sure `dir` is a directory only this user can use, creating it if need be: a real
/// directory (not a symbolic link), owned by this user, with no access for anyone else.
///
/// The runtime cookie directories have predictable names, and the last fallback is under the
/// shared temporary directory, where any local user could create the directory first and wait
/// for a node to write its admin cookie into it. A directory that fails this check is not used.
#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let refuse = |why: &str| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} {why}", dir.display()),
        ))
    };
    create_dir_owner_only(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return refuse("is not a directory");
    }
    // Only the owner (or root) can change a directory's mode, so this fails for a directory
    // someone else made writable for us.
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    // The owner must be this user. The standard library can't name our user id, so compare
    // with a file we create here ourselves.
    let mut nonce = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce);
    let probe = dir.join(format!(".owner-{:016x}.tmp", u64::from_le_bytes(nonce)));
    let ours = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|f| f.metadata())
        .map(|m| m.uid());
    let _ = fs::remove_file(&probe);
    let after = fs::symlink_metadata(dir)?;
    if !after.file_type().is_dir() || after.uid() != ours? {
        return refuse("belongs to another user");
    }
    if after.permissions().mode() & 0o077 != 0 {
        return refuse("is open to other users");
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    create_dir_owner_only(dir)
}

fn user_admin_runtime_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(3);
    #[cfg(windows)]
    {
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            dirs.push(PathBuf::from(local).join("Credits").join("admin"));
        }
        // On Windows, `%TEMP%` resolves to `%USERPROFILE%\AppData\Local\Temp`, which inherits
        // the current user's private profile NTFS ACL while remaining writable in CI sandboxes.
        dirs.push(env::temp_dir().join("xcr-admin"));
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR") {
            dirs.push(PathBuf::from(xdg).join("xcr-admin"));
        }
        if let Some(home) = env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join(".xcr").join("admin"));
        }
        let user = env::var("USER")
            .or_else(|_| env::var("LOGNAME"))
            .unwrap_or_else(|_| String::from("uid"));
        let safe_user: String = user
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        dirs.push(env::temp_dir().join(format!("xcr-admin-{safe_user}")));
    }
    dirs
}

/// Reads a 32-byte admin token from either `<dir>/admin.cookie` or a direct cookie file path.
pub fn read_admin_token(dir_or_file: &Path) -> Option<[u8; 32]> {
    let candidate = if dir_or_file.is_dir() {
        dir_or_file.join(ADMIN_COOKIE_FILE)
    } else {
        dir_or_file.to_path_buf()
    };
    let raw = fs::read_to_string(candidate).ok()?;
    parse_hex_32(&raw)
}

/// `true` if the cookie file at `path` is a regular file that only its owner can read. A cookie
/// other users could read, or one reached through a symbolic link, may already be known to
/// them, so it is replaced with a fresh one and not merely tightened.
fn cookie_is_private(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file() && owner_only(&meta))
}

/// `true` if the file's mode gives no access to its group or to others. Windows has no such
/// mode; see the module documentation.
#[cfg(unix)]
fn owner_only(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn owner_only(_meta: &fs::Metadata) -> bool {
    true
}

/// Loads `<data_dir>/admin.cookie`, or creates a fresh 256-bit OS-random cookie that only the
/// owner can read (`0600`, set when the file is created). An existing cookie that other users
/// could read is replaced by a fresh one.
pub fn load_or_create_admin_token(data_dir: &Path) -> io::Result<[u8; 32]> {
    fs::create_dir_all(data_dir)?;
    let cookie_path = data_dir.join(ADMIN_COOKIE_FILE);
    if cookie_is_private(&cookie_path)
        && let Some(existing) = read_admin_token(&cookie_path)
    {
        return Ok(existing);
    }
    let fresh = xcr_crypto::os_random_32();
    let hex_line = encode_hex_32(&fresh);
    write_owner_only_file(&cookie_path, hex_line.as_bytes())?;
    Ok(fresh)
}

/// Records `token` for `port` in-process and best-effort in the current OS user's private runtime
/// cookie directory so local CLI commands run by the same user authenticate seamlessly.
pub fn register_local_admin_token(port: u16, token: [u8; 32]) {
    let hex_line = encode_hex_32(&token);
    if let Ok(mut guard) = local_tokens().lock() {
        guard.insert(port, ZeroizingSeed::new(token));
    }
    for dir in user_admin_runtime_dirs() {
        if write_runtime_cookie(&dir, port, hex_line.as_bytes()).is_ok() {
            break;
        }
    }
}

/// Writes one port's cookie into the runtime directory `dir`, which must be private to this
/// user ([`ensure_private_dir`]).
fn write_runtime_cookie(dir: &Path, port: u16, hex_line: &[u8]) -> io::Result<()> {
    ensure_private_dir(dir)?;
    write_owner_only_file(&dir.join(format!("port-{port}.cookie")), hex_line)
}

/// Configures an explicit cookie file or `--data-dir` path for subsequent admin RPC calls in this
/// CLI process.
pub fn set_explicit_admin_cookie_path(path: Option<PathBuf>) {
    if let Ok(mut guard) = explicit_cookie_slot().lock() {
        *guard = path;
    }
}

/// Resolves the 32-byte admin token for `node_addr` from explicit CLI config, `XCR_ADMIN_COOKIE`,
/// the in-process daemon registry, `.xcr-data`, or the current OS user's private runtime directory.
pub fn resolve_admin_token_for_node(node_addr: SocketAddr) -> Option<[u8; 32]> {
    if let Ok(guard) = explicit_cookie_slot().lock()
        && let Some(ref p) = *guard
        && let Some(tok) = read_admin_token(p)
    {
        return Some(tok);
    }
    if let Ok(val) = env::var(ADMIN_COOKIE_ENV) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            if let Some(tok) = parse_hex_32(trimmed) {
                return Some(tok);
            }
            if let Some(tok) = read_admin_token(Path::new(trimmed)) {
                return Some(tok);
            }
        }
    }
    if let Ok(guard) = local_tokens().lock()
        && let Some(seed) = guard.get(&node_addr.port())
    {
        return Some(*seed.as_bytes());
    }
    let default_dir = Path::new(".xcr-data");
    if let Ok(port_str) = fs::read_to_string(default_dir.join("bound_port.txt"))
        && port_str.trim().parse::<u16>().ok() == Some(node_addr.port())
        && let Some(tok) = read_admin_token(default_dir)
    {
        return Some(tok);
    }
    for dir in user_admin_runtime_dirs() {
        if let Some(tok) = read_admin_token(&dir.join(format!("port-{}.cookie", node_addr.port())))
        {
            return Some(tok);
        }
    }
    read_admin_token(default_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_reload_and_resolve_admin_token_roundtrip() {
        let dir = env::temp_dir().join(format!("xcr_admin_cookie_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let t1 = load_or_create_admin_token(&dir).unwrap();
        let t2 = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(t1, t2);
        assert_eq!(read_admin_token(&dir), Some(t1));
        register_local_admin_token(65431, t1);
        let addr: SocketAddr = "127.0.0.1:65431".parse().unwrap();
        assert_eq!(resolve_admin_token_for_node(addr), Some(t1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn scratch(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("xcr_admin_cookie_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The cookie is 0600 from the moment it exists, and writing it leaves no other file behind.
    #[cfg(unix)]
    #[test]
    fn a_new_cookie_is_owner_only_and_leaves_no_temporary_file() {
        let dir = scratch("mode");
        let token = load_or_create_admin_token(&dir).unwrap();
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        assert_eq!(mode_of(&cookie), 0o600);
        assert_eq!(read_admin_token(&cookie), Some(token));
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(ADMIN_COOKIE_FILE)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file someone prepared at the cookie's path, readable by others, never receives the
    /// secret: it is replaced by a new owner-only file. The prepared file's own contents (here
    /// seen through a second name for it) stay as they were.
    #[cfg(unix)]
    #[test]
    fn the_secret_never_goes_into_a_file_that_was_already_there() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("planted");
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let planted = dir.join("planted");
        fs::write(&planted, "not a token\n").unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o666)).unwrap();
        fs::hard_link(&planted, &cookie).unwrap();

        let token = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(fs::read_to_string(&planted).unwrap(), "not a token\n");
        assert_eq!(mode_of(&cookie), 0o600);
        assert_eq!(read_admin_token(&cookie), Some(token));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A symbolic link at the cookie's path is replaced, not followed: the file it points to
    /// is left alone.
    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_at_the_cookie_path_is_replaced_not_followed() {
        let dir = scratch("symlink");
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let victim = dir.join("victim");
        fs::write(&victim, "keep me\n").unwrap();
        std::os::unix::fs::symlink(&victim, &cookie).unwrap();

        let token = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me\n");
        assert!(fs::symlink_metadata(&cookie).unwrap().file_type().is_file());
        assert_eq!(read_admin_token(&cookie), Some(token));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A valid cookie that other users could read may be known to them, so the node makes a
    /// new one; a cookie that was private all along is kept.
    #[cfg(unix)]
    #[test]
    fn a_cookie_others_could_read_is_replaced_and_a_private_one_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("rotate");
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let first = load_or_create_admin_token(&dir).unwrap();
        assert_eq!(load_or_create_admin_token(&dir).unwrap(), first);

        fs::set_permissions(&cookie, fs::Permissions::from_mode(0o644)).unwrap();
        let second = load_or_create_admin_token(&dir).unwrap();
        assert_ne!(second, first);
        assert_eq!(mode_of(&cookie), 0o600);
        assert_eq!(load_or_create_admin_token(&dir).unwrap(), second);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The per-user runtime directory must be this user's own, private directory: one that is
    /// open to others is closed first, and a symbolic link in its place is refused.
    #[cfg(unix)]
    #[test]
    fn a_runtime_directory_must_be_private_and_not_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("runtime");
        let line = encode_hex_32(&[7u8; 32]);

        let fresh = base.join("fresh");
        write_runtime_cookie(&fresh, 9501, line.as_bytes()).unwrap();
        assert_eq!(mode_of(&fresh), 0o700);
        assert_eq!(mode_of(&fresh.join("port-9501.cookie")), 0o600);
        assert_eq!(
            read_admin_token(&fresh.join("port-9501.cookie")),
            Some([7u8; 32])
        );

        let loose = base.join("loose");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
        write_runtime_cookie(&loose, 9501, line.as_bytes()).unwrap();
        assert_eq!(mode_of(&loose), 0o700);

        let elsewhere = base.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        assert!(write_runtime_cookie(&link, 9501, line.as_bytes()).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&base);
    }
}
