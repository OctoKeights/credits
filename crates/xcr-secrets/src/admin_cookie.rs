// SPDX-License-Identifier: Apache-2.0

//! Per-node 256-bit loopback operator authentication cookie (`<data_dir>/admin.cookie`).
//!
//! Protects local daemon lifecycle and genesis/release-seeding RPCs (`ShutdownDaemon`,
//! `UnlockMainnetGenesis`, `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`) so that another
//! unprivileged OS user or sandboxed process sharing `127.0.0.1` cannot shut down or mutate a
//! running `xcr-node` without filesystem read access to the node owner's `admin.cookie`.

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

fn write_owner_only_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            let _ = builder.create(parent);
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    f.write_all(contents)?;
    f.sync_all()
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

/// Loads an existing `<data_dir>/admin.cookie` or creates a fresh 256-bit OS-random cookie with
/// owner-only (`0600`) permissions.
pub fn load_or_create_admin_token(data_dir: &Path) -> io::Result<[u8; 32]> {
    fs::create_dir_all(data_dir)?;
    let cookie_path = data_dir.join(ADMIN_COOKIE_FILE);
    if let Some(existing) = read_admin_token(&cookie_path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cookie_path, fs::Permissions::from_mode(0o600));
        }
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
        if write_owner_only_file(
            &dir.join(format!("port-{port}.cookie")),
            hex_line.as_bytes(),
        )
        .is_ok()
        {
            break;
        }
    }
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
}
