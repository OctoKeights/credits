//! Cryptographically Verified **In-Place Self-Updater (`updater.rs`)** for Credits Desktop.
//!
//! - **Pinned Curve25519 Release Key (`OFFICIAL_RELEASE_PUBKEY_HEX`):** Refuses any update manifest
//!   or binary that is not signed by the offline release keypair and verified end-to-end via SHA-256.
//! - **Zero-UAC Silent Staging:** Downloads updates silently in the background (`CREATE_NO_WINDOW`)
//!   and swaps `<current_exe>` -> `<current_exe>.old` in place on NTFS before relaunching.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use xcr_sdk::{DesktopUpdateManifest, decode_hex_32};

pub const APP_BUILD_NUMBER: u64 = xcr_types::BUILD_NUMBER;
pub const APP_GIT_SHA: &str = xcr_types::GIT_SHORT_SHA;
pub const APP_FULL_VERSION: &str = xcr_types::FULL_VERSION;

/// Hardcoded official Curve25519 release-signing public key (`5209f3b37291...`).
/// Corresponding private seed lives strictly offline in `.local-secrets/release-signing-v2.wallet`.
///
/// It replaced `7c597663533b...` on 2026-11-30: that key came from a build whose seeds could be
/// guessed (`docs/QUANTUM_READINESS.md` §3.4). The first release that pins this key is signed
/// with the old one, so installed apps accept it; every later release is signed with this one.
pub const OFFICIAL_RELEASE_PUBKEY_HEX: &str =
    "5209f3b372912a03d185bfa8c0523bd38dc09d5c7b62a73574ae380fa0f79902";

pub const UPDATE_MANIFEST_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/xcr-org/xcr-credits/desktop-binaries/desktop-update.manifest",
    "https://github.com/xcr-org/xcr-credits/releases/download/v0.3.0-testnet/desktop-update.manifest",
    "https://github.com/xcr-org/xcr-credits/releases/latest/download/desktop-update.manifest",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoUpdateStatus {
    UpToDate,
    Checking,
    Available {
        manifest: DesktopUpdateManifest,
    },
    Downloading {
        display_version: String,
        required_by_epoch: Option<u64>,
    },
    StagedReady {
        manifest: DesktopUpdateManifest,
    },
    Error(String),
}

/// How long an epoch lasts, on every network.
const EPOCH_SECS: u64 = 60;

/// Short notice shown beside an update when its signed manifest names a required epoch. It gives
/// the date that epoch arrives, worked out from the network's `current_epoch` and the time now,
/// so it's right on the practice network and the main network alike.
pub fn required_epoch_notice(
    required_by_epoch: Option<u64>,
    current_epoch: u64,
    now_unix: u64,
) -> Option<String> {
    let required = required_by_epoch?;
    if current_epoch == 0 {
        // Not synced yet, so there's no date to give.
        return Some(String::from("Required for an upcoming network upgrade"));
    }
    if required <= current_epoch {
        return Some(String::from("Required now"));
    }
    let when = now_unix.saturating_add((required - current_epoch).saturating_mul(EPOCH_SECS));
    Some(format!("Required by {}", long_date(when)))
}

/// `14 March 2027` for a Unix time, in UTC.
fn long_date(t: u64) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let iso = xcr_sdk::utc_date_string(t);
    let mut parts = iso.split('-');
    let year = parts.next();
    let month = parts.next().and_then(|m| m.parse::<usize>().ok());
    let day = parts.next().and_then(|d| d.parse::<u32>().ok());
    match (year, month, day) {
        (Some(y), Some(m @ 1..=12), Some(d)) => format!("{d} {} {y}", MONTHS[m - 1]),
        _ => iso,
    }
}

pub fn pinned_release_pubkey() -> [u8; 32] {
    decode_hex_32(OFFICIAL_RELEASE_PUBKEY_HEX).expect("valid 64-hex pinned release public key")
}

/// Removes any leftover `xcr-desktop*.old` or legacy `credit-desktop*.old` binaries on startup.
pub fn cleanup_old_binary_on_startup() {
    if let Ok(cur) = env::current_exe()
        && let Some(dir) = cur.parent()
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && (name.starts_with("xcr-desktop") || name.starts_with("credit-desktop"))
                && name.ends_with(".old")
                && p != cur
            {
                let _ = fs::remove_file(p);
            }
        }
    }
}

/// Normalizes `current_exe` back to its canonical `.exe` path even if the running binary was renamed
/// to `*.old` while open.
fn canonical_target_exe(current_exe: &Path) -> PathBuf {
    if let (Some(dir), Some(name)) = (
        current_exe.parent(),
        current_exe.file_name().and_then(|n| n.to_str()),
    ) && name.ends_with(".old")
    {
        if name.starts_with("xcr-desktop.exe") {
            return dir.join("xcr-desktop.exe");
        }
        if name.starts_with("credit-desktop.exe") {
            return dir.join("credit-desktop.exe");
        }
    }
    current_exe.to_path_buf()
}

fn silent_curl_download(url: &str, dest: &Path, max_secs: u32) -> io::Result<()> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--max-time",
        &max_secs.to_string(),
        "-H",
        "Cache-Control: no-cache",
        url,
        "-o",
    ])
    .arg(dest);

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let status = cmd.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("curl exited with {status}")))
    }
}

/// Fetches and cryptographically verifies the latest `DesktopUpdateManifest`.
/// Returns `Ok(Some(manifest))` strictly when `manifest.build_number > APP_BUILD_NUMBER` and
/// `manifest.verify_signature(&pinned_release_pubkey())` succeeds.
pub fn fetch_verified_newer_manifest(
    app_dir: &Path,
) -> Result<Option<DesktopUpdateManifest>, String> {
    let pk = pinned_release_pubkey();
    let tmp_manifest = app_dir.join(".update_check.manifest.tmp");
    let mut last_err = String::from("manifest unreachable");

    for &url in UPDATE_MANIFEST_URLS {
        if let Err(e) = silent_curl_download(url, &tmp_manifest, 12) {
            last_err = format!("{e}");
            continue;
        }
        let Ok(txt) = fs::read_to_string(&tmp_manifest) else {
            continue;
        };
        let _ = fs::remove_file(&tmp_manifest);

        let Some(manifest) = DesktopUpdateManifest::from_manifest_text(&txt) else {
            last_err = String::from("malformed update manifest");
            continue;
        };
        if !manifest.verify_signature(&pk) {
            return Err(String::from(
                "SECURITY ALERT: rejected update manifest with invalid release signature",
            ));
        }
        if manifest.build_number > APP_BUILD_NUMBER {
            return Ok(Some(manifest));
        }
        return Ok(None);
    }
    let _ = fs::remove_file(&tmp_manifest);
    Err(last_err)
}

/// Downloads the signed executable into `app_dir/staged-xcr-desktop.exe` and verifies
/// both its Curve25519 Schnorr manifest signature and full SHA-256 binary hash.
pub fn download_and_verify_staged_binary(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<PathBuf, String> {
    let pk = pinned_release_pubkey();
    if !manifest.verify_signature(&pk) {
        return Err(String::from("invalid manifest signature"));
    }
    let dl_tmp = app_dir.join("staged-xcr-desktop.exe.part");
    let staged_final = app_dir.join("staged-xcr-desktop.exe");
    let _ = fs::remove_file(&dl_tmp);

    silent_curl_download(&manifest.windows_x86_64_url, &dl_tmp, 120)
        .map_err(|e| format!("download failed: {e}"))?;

    let bytes = fs::read(&dl_tmp).map_err(|e| format!("read staged file failed: {e}"))?;
    if bytes.len() < 500_000 || !bytes.starts_with(b"MZ") {
        let _ = fs::remove_file(&dl_tmp);
        return Err(String::from(
            "downloaded file is not a valid Windows executable",
        ));
    }
    if !manifest.verify_downloaded_binary(&pk, &bytes) {
        let _ = fs::remove_file(&dl_tmp);
        return Err(String::from(
            "SECURITY ALERT: SHA-256 mismatch against signed manifest — update aborted",
        ));
    }

    let _ = fs::remove_file(&staged_final);
    fs::rename(&dl_tmp, &staged_final).map_err(|e| format!("stage rename failed: {e}"))?;
    Ok(staged_final)
}

/// Re-verifies the staged update right before installation (preventing TOCTOU tampering),
/// swaps `<target_exe>` -> `<target_exe>.<pid>.old` (or spawns a post-exit swapper if locked),
/// writes the new binary, and relaunches it.
pub fn apply_staged_update_and_relaunch(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<(), String> {
    let pk = pinned_release_pubkey();
    let staged_path = app_dir.join("staged-xcr-desktop.exe");
    let bytes = fs::read(&staged_path).map_err(|e| format!("missing staged update: {e}"))?;
    if bytes.len() < 500_000
        || !bytes.starts_with(b"MZ")
        || !manifest.verify_downloaded_binary(&pk, &bytes)
    {
        let _ = fs::remove_file(&staged_path);
        return Err(String::from(
            "staged binary failed pre-launch signature check",
        ));
    }

    let current_exe = env::current_exe().map_err(|e| format!("locate current_exe failed: {e}"))?;
    let target_exe = canonical_target_exe(&current_exe);
    let pid = std::process::id();
    let mut old_os = target_exe.clone().into_os_string();
    old_os.push(format!(".{pid}.old"));
    let old_exe = PathBuf::from(old_os);
    let _ = fs::remove_file(&old_exe);

    // Fast Path: direct NTFS rename `<target_exe>` -> `<target_exe>.<pid>.old` + write:
    let direct_ok = if target_exe.exists() {
        if fs::rename(&target_exe, &old_exe).is_ok() {
            if fs::write(&target_exe, &bytes).is_ok() {
                true
            } else {
                let _ = fs::rename(&old_exe, &target_exe);
                false
            }
        } else {
            false
        }
    } else {
        fs::write(&target_exe, &bytes).is_ok()
    };

    if direct_ok {
        let _ = fs::remove_file(&staged_path);
        let _ = Command::new(&target_exe).spawn();
        std::process::exit(0);
    }

    // Fallback Path (Windows): if antivirus or a previously renamed `.old` handle blocked in-place
    // rename (`os error 5`), spawn a silent post-exit PowerShell swapper that waits for `pid` to
    // exit, copies the verified `staged-xcr-desktop.exe` into place, and relaunches cleanly!
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let helper_ps1 = app_dir.join("apply_staged_update.ps1");
        let staged_esc = staged_path.to_string_lossy().replace('\'', "''");
        let target_esc = target_exe.to_string_lossy().replace('\'', "''");
        let old_esc = old_exe.to_string_lossy().replace('\'', "''");
        let script = format!(
            "Wait-Process -Id {pid} -Timeout 12 -ErrorAction SilentlyContinue\r\n\
             Start-Sleep -Milliseconds 350\r\n\
             if (Test-Path -LiteralPath '{target_esc}') {{\r\n\
                 Move-Item -Force -LiteralPath '{target_esc}' -Destination '{old_esc}' -ErrorAction SilentlyContinue\r\n\
             }}\r\n\
             Copy-Item -Force -LiteralPath '{staged_esc}' -Destination '{target_esc}'\r\n\
             Remove-Item -Force -LiteralPath '{staged_esc}' -ErrorAction SilentlyContinue\r\n\
             Start-Process -FilePath '{target_esc}'\r\n"
        );
        fs::write(&helper_ps1, script).map_err(|e| format!("helper script write failed: {e}"))?;

        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&helper_ps1)
        .creation_flags(CREATE_NO_WINDOW);

        cmd.spawn()
            .map_err(|e| format!("failed to launch post-exit updater: {e}"))?;
        std::process::exit(0);
    }

    #[cfg(not(target_os = "windows"))]
    {
        Err(String::from("live executable replacement failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_release_pubkey_is_valid_64_hex() {
        let pk = pinned_release_pubkey();
        assert_ne!(pk, [0u8; 32]);
    }

    #[test]
    fn required_epoch_notice_gives_a_date() {
        // 1 January 2027, 00:00 UTC.
        let now = 1_798_761_600;
        assert_eq!(required_epoch_notice(None, 100, now), None);
        // A day of one-minute epochs ahead.
        assert_eq!(
            required_epoch_notice(Some(100 + 1_440), 100, now).as_deref(),
            Some("Required by 2 January 2027")
        );
        assert_eq!(
            required_epoch_notice(Some(100), 100, now).as_deref(),
            Some("Required now")
        );
        assert_eq!(
            required_epoch_notice(Some(100), 0, now).as_deref(),
            Some("Required for an upcoming network upgrade")
        );
    }
}
