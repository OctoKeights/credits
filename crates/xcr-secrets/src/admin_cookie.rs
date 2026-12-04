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
//! The cookie is created owner-only in the call that creates the file (`0600` on Unix, a
//! protected access-control list for this user and `SYSTEM` on Windows: see
//! [`crate::owner_only`]), and is read back only while it is still private. The per-user runtime
//! copies live in a folder checked to be this user's own and private, never in a shared
//! temporary folder. A cookie is never sent to a node on another port than the one it was made
//! for.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::ZeroizingSeed;
use crate::owner_only::{
    ensure_owner_only_dir, is_owner_only, read_owner_only_file, write_owner_only_file,
};

/// File name written inside a node's `--data-dir`.
pub const ADMIN_COOKIE_FILE: &str = "admin.cookie";

/// Environment variable overriding the admin cookie file path (or raw 64-hex token).
pub const ADMIN_COOKIE_ENV: &str = "XCR_ADMIN_COOKIE";

/// File beside the cookie in which a node records the port it listens on.
pub const BOUND_PORT_FILE: &str = "bound_port.txt";

/// The data folder a node uses when started without `--data-dir`, relative to where it runs.
const DEFAULT_DATA_DIR: &str = ".xcr-data";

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

fn user_admin_runtime_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(2);
    #[cfg(windows)]
    {
        if let Some(local) = usable_base_dir("LOCALAPPDATA") {
            dirs.push(local.join("Credits").join("admin"));
        }
        // `%TEMP%` is under the user's profile; the folder made in it is owner-only all the same.
        dirs.push(env::temp_dir().join("xcr-admin"));
    }
    #[cfg(not(windows))]
    {
        // Never the shared temporary folder: anyone could make a folder with a predictable
        // name there first. With neither variable set, there is no runtime copy.
        if let Some(xdg) = usable_base_dir("XDG_RUNTIME_DIR") {
            dirs.push(xdg.join("xcr-admin"));
        }
        if let Some(home) = usable_base_dir("HOME") {
            dirs.push(home.join(".xcr").join("admin"));
        }
    }
    dirs
}

/// The folder named by the environment variable `var`, if it is set to an absolute path.
fn usable_base_dir(var: &str) -> Option<PathBuf> {
    let dir = PathBuf::from(env::var_os(var)?);
    dir.is_absolute().then_some(dir)
}

/// Reads a 32-byte admin token from either `<dir>/admin.cookie` or a direct cookie file path.
///
/// The file is read only if it is private ([`read_owner_only_file`]): a regular file, not a
/// link, owned by this user and open to no one else. A cookie others can read may already be
/// known to them, and one in a file someone else controls may be theirs, so either is ignored.
pub fn read_admin_token(dir_or_file: &Path) -> Option<[u8; 32]> {
    let candidate = if dir_or_file.is_dir() {
        dir_or_file.join(ADMIN_COOKIE_FILE)
    } else {
        dir_or_file.to_path_buf()
    };
    let raw = read_owner_only_file(&candidate).ok()?;
    parse_hex_32(std::str::from_utf8(&raw).ok()?)
}

/// The cookie at `dir_or_file`, if it may be sent to the node on `port`.
///
/// A node writes the port it listens on to `bound_port.txt` beside its cookie. If that file is
/// there and names another port, the cookie belongs to another node and is not sent: whatever
/// listens on `port` could be anyone's. `require_port` is for the guessed `.xcr-data` folder,
/// whose cookie is used only when the port file is there and matches.
fn admin_token_for_port(dir_or_file: &Path, port: u16, require_port: bool) -> Option<[u8; 32]> {
    let dir = if dir_or_file.is_dir() {
        dir_or_file
    } else {
        dir_or_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    };
    match fs::read_to_string(dir.join(BOUND_PORT_FILE)) {
        Ok(text) if text.trim().parse::<u16>().ok() != Some(port) => return None,
        Ok(_) => {}
        Err(_) if require_port => return None,
        Err(_) => {}
    }
    read_admin_token(dir_or_file)
}

/// Loads `<data_dir>/admin.cookie`, or creates a fresh 256-bit OS-random cookie that only the
/// owner can read (`0600` on Unix, an owner-only access-control list on Windows, set when the
/// file is created). An existing cookie that other users could read, or that is a link or not
/// this user's, is replaced by a fresh one.
pub fn load_or_create_admin_token(data_dir: &Path) -> io::Result<[u8; 32]> {
    fs::create_dir_all(data_dir)?;
    let cookie_path = data_dir.join(ADMIN_COOKIE_FILE);
    if let Some(existing) = read_admin_token(&cookie_path) {
        return Ok(existing);
    }
    let fresh = xcr_crypto::os_random_32();
    let hex_line = encode_hex_32(&fresh);
    write_owner_only_file(&cookie_path, hex_line.as_bytes())?;
    Ok(fresh)
}

/// Records `token` for `port` in this process, and in the current OS user's private runtime
/// folder (`$XDG_RUNTIME_DIR/xcr-admin`, else `~/.xcr/admin`; on Windows
/// `%LOCALAPPDATA%\Credits\admin`, else `%TEMP%\xcr-admin`) so that commands the same user
/// runs find it.
///
/// The in-process record is always made. The error says that no runtime folder could take the
/// copy: on Unix that includes having neither `XDG_RUNTIME_DIR` nor `HOME` set to an absolute
/// path, since a shared temporary folder is never used. Commands can still name the cookie with
/// `--admin-cookie`.
pub fn register_local_admin_token(port: u16, token: [u8; 32]) -> io::Result<()> {
    let hex_line = encode_hex_32(&token);
    if let Ok(mut guard) = local_tokens().lock() {
        guard.insert(port, ZeroizingSeed::new(token));
    }
    let mut last_error = io::Error::new(
        io::ErrorKind::NotFound,
        "no private runtime folder: set XDG_RUNTIME_DIR or HOME",
    );
    for dir in user_admin_runtime_dirs() {
        match write_runtime_cookie(&dir, port, hex_line.as_bytes()) {
            Ok(()) => return Ok(()),
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

/// Writes one port's cookie into the runtime folder `dir`, which must be private to this user
/// ([`ensure_owner_only_dir`]).
fn write_runtime_cookie(dir: &Path, port: u16, hex_line: &[u8]) -> io::Result<()> {
    ensure_owner_only_dir(dir)?;
    write_owner_only_file(&runtime_cookie_path(dir, port), hex_line)
}

fn runtime_cookie_path(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!("port-{port}.cookie"))
}

/// The runtime copy of the cookie for `port`, if the runtime folder it is in is private too.
fn read_runtime_cookie(dir: &Path, port: u16) -> Option<[u8; 32]> {
    if !is_owner_only(dir) {
        return None;
    }
    read_admin_token(&runtime_cookie_path(dir, port))
}

/// Configures an explicit cookie file or `--data-dir` path for subsequent admin RPC calls in this
/// CLI process.
pub fn set_explicit_admin_cookie_path(path: Option<PathBuf>) {
    if let Ok(mut guard) = explicit_cookie_slot().lock() {
        *guard = path;
    }
}

/// Resolves the 32-byte admin token for `node_addr` from, in order: the explicit
/// `--admin-cookie` path, `XCR_ADMIN_COOKIE` (a token, or a path), the in-process daemon
/// registry, this user's private runtime copy for that port, and `./.xcr-data/admin.cookie` when
/// `./.xcr-data/bound_port.txt` names that port.
///
/// Every cookie file is read only if it is private ([`read_admin_token`]), and a cookie whose
/// node listens on another port (its `bound_port.txt` says so) is never returned: the token is
/// sent to whatever listens on `node_addr`, which could be another user's program.
pub fn resolve_admin_token_for_node(node_addr: SocketAddr) -> Option<[u8; 32]> {
    let port = node_addr.port();
    if let Ok(guard) = explicit_cookie_slot().lock()
        && let Some(ref p) = *guard
        && let Some(tok) = admin_token_for_port(p, port, false)
    {
        return Some(tok);
    }
    if let Ok(val) = env::var(ADMIN_COOKIE_ENV) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            if let Some(tok) = parse_hex_32(trimmed) {
                return Some(tok);
            }
            if let Some(tok) = admin_token_for_port(Path::new(trimmed), port, false) {
                return Some(tok);
            }
        }
    }
    if let Ok(guard) = local_tokens().lock()
        && let Some(seed) = guard.get(&port)
    {
        return Some(*seed.as_bytes());
    }
    for dir in user_admin_runtime_dirs() {
        if let Some(tok) = read_runtime_cookie(&dir, port) {
            return Some(tok);
        }
    }
    admin_token_for_port(Path::new(DEFAULT_DATA_DIR), port, true)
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
        let _ = register_local_admin_token(65431, t1);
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

    /// Proves CLAIM-NET-06: the cookie is 0600 from the moment it exists, and writing it leaves no other file behind.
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

    /// A cookie is only ever sent to the node it was made for: one whose `bound_port.txt`
    /// names another port is not returned, from the guessed `.xcr-data` folder or from a path
    /// the operator gave. The guessed folder also needs the port file to be there.
    #[cfg(unix)]
    #[test]
    fn a_cookie_for_another_port_is_never_returned() {
        let dir = scratch("port");
        let token = load_or_create_admin_token(&dir).unwrap();
        let cookie = dir.join(ADMIN_COOKIE_FILE);

        assert_eq!(admin_token_for_port(&dir, 9601, true), None);
        assert_eq!(admin_token_for_port(&dir, 9601, false), Some(token));

        fs::write(dir.join(BOUND_PORT_FILE), "9601\n").unwrap();
        assert_eq!(admin_token_for_port(&dir, 9601, true), Some(token));
        assert_eq!(admin_token_for_port(&cookie, 9601, false), Some(token));
        assert_eq!(admin_token_for_port(&dir, 9602, true), None);
        assert_eq!(admin_token_for_port(&dir, 9602, false), None);
        assert_eq!(admin_token_for_port(&cookie, 9602, false), None);

        // Through the explicit `--admin-cookie` path as the CLI sets it.
        set_explicit_admin_cookie_path(Some(cookie.clone()));
        let other_node: SocketAddr = "127.0.0.1:9602".parse().unwrap();
        let this_node: SocketAddr = "127.0.0.1:9601".parse().unwrap();
        assert_eq!(resolve_admin_token_for_node(this_node), Some(token));
        assert_ne!(resolve_admin_token_for_node(other_node), Some(token));
        set_explicit_admin_cookie_path(None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Proves CLAIM-NET-06: reading checks what writing ensures: a cookie others can read, or one reached through a
    /// symbolic link, is not used, even though it holds a well-formed token.
    #[cfg(unix)]
    #[test]
    fn a_cookie_others_can_read_or_behind_a_link_is_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("read");
        let line = encode_hex_32(&[9u8; 32]);

        let open = dir.join("open.cookie");
        fs::write(&open, &line).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_admin_token(&open), None);
        fs::set_permissions(&open, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_admin_token(&open), Some([9u8; 32]));

        let private = dir.join("private");
        fs::create_dir(&private).unwrap();
        let token = load_or_create_admin_token(&private).unwrap();
        let link = dir.join("link.cookie");
        std::os::unix::fs::symlink(private.join(ADMIN_COOKIE_FILE), &link).unwrap();
        assert_eq!(read_admin_token(&private), Some(token));
        assert_eq!(read_admin_token(&link), None);
        assert_eq!(admin_token_for_port(&link, 9603, false), None);

        // A runtime copy is read only from a private runtime folder.
        let runtime = dir.join("runtime");
        write_runtime_cookie(&runtime, 9603, line.as_bytes()).unwrap();
        assert_eq!(read_runtime_cookie(&runtime, 9603), Some([9u8; 32]));
        assert_eq!(read_runtime_cookie(&runtime, 9604), None);
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(read_runtime_cookie(&runtime, 9603), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The runtime copies never go to the shared temporary folder.
    #[test]
    fn runtime_folders_are_never_in_the_shared_temporary_folder() {
        for dir in user_admin_runtime_dirs() {
            assert!(dir.is_absolute(), "{}", dir.display());
            #[cfg(not(windows))]
            assert!(!dir.starts_with(env::temp_dir()), "{}", dir.display());
        }
    }

    /// Proves CLAIM-NET-06: on Windows the cookie is created with an owner-only access-control list, and a cookie
    /// file that merely inherits its folder's permissions is not read and is replaced.
    #[cfg(windows)]
    #[test]
    fn on_windows_the_cookie_has_an_owner_only_list() {
        let dir = env::temp_dir().join(format!("xcr_admin_cookie_win_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cookie = dir.join(ADMIN_COOKIE_FILE);
        let token = load_or_create_admin_token(&dir).unwrap();
        assert!(is_owner_only(&cookie));
        assert_eq!(read_admin_token(&dir), Some(token));

        fs::remove_file(&cookie).unwrap();
        fs::write(&cookie, encode_hex_32(&token)).unwrap();
        assert!(!is_owner_only(&cookie));
        assert_eq!(read_admin_token(&dir), None);
        let fresh = load_or_create_admin_token(&dir).unwrap();
        assert_ne!(fresh, token);
        assert!(is_owner_only(&cookie));

        let runtime = dir.join("runtime");
        write_runtime_cookie(&runtime, 9605, encode_hex_32(&fresh).as_bytes()).unwrap();
        assert!(is_owner_only(&runtime));
        assert_eq!(read_runtime_cookie(&runtime, 9605), Some(fresh));
        let _ = fs::remove_dir_all(&dir);
    }
}
