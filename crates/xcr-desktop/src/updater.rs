//! Cryptographically Verified **In-Place Self-Updater (`updater.rs`)** for Credits Desktop.
//!
//! - **Pinned Release Key (`OFFICIAL_RELEASE_PUBKEY_HEX` + optional V3 Hybrid Commitment):**
//!   Refuses any update manifest or binary that is not signed by the offline release keypair and
//!   verified end-to-end via SHA-256 (`docs/QUANTUM_READINESS.md` item 15).
//! - **Cross-OS Safety Guard:** Only stages or applies `windows_x86_64_url` PE `.exe` binaries
//!   when compiled for `windows` + `x86_64`, preventing cross-OS self-bricking on macOS/Linux.
//! - **Zero-UAC Silent Staging:** Downloads updates silently in the background (`CREATE_NO_WINDOW`)
//!   and swaps `<current_exe>` -> `<current_exe>.old` in place on NTFS before relaunching.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use xcr_sdk::{DesktopUpdateManifest, decode_hex_32};

include!(concat!(env!("OUT_DIR"), "/desktop_version_meta.rs"));
pub const APP_GIT_SHA: &str = env!("XCR_DESKTOP_COMPUTED_GIT_SHA");
pub const APP_FULL_VERSION: &str = env!("XCR_DESKTOP_FULL_VERSION");

/// Hardcoded official Curve25519 release-signing public key (`5209f3b37291...`).
/// Corresponding private seed is kept strictly offline.
///
/// It replaced `7c597663533b...` on 2026-11-30: that key came from a build whose seeds could be
/// guessed (`docs/QUANTUM_READINESS.md` §3.4). The first release that pins this key is signed
/// with the old one, so installed apps accept it; every later release is signed with this one.
pub const OFFICIAL_RELEASE_PUBKEY_HEX: &str =
    "5209f3b372912a03d185bfa8c0523bd38dc09d5c7b62a73574ae380fa0f79902";

/// Optional pinned 32-byte `HybridSchnorr25519MlDsa65` key-bundle commitment (`64` hex chars) for
/// V3 post-quantum manifest verification (`docs/QUANTUM_READINESS.md` item 15).
///
/// While `None` (prior to the hybrid release-key handover), `verify_manifest_signatures` requires
/// a valid V1/V2 signature under [`OFFICIAL_RELEASE_PUBKEY_HEX`] AND, whenever a manifest carries
/// V3 hybrid fields, also verifies the V3 hybrid Schnorr + ML-DSA-65 signature. Once set to
/// `Some("<64-hex>")` in the handover release, every subsequent update MUST carry a valid V3
/// hybrid signature matching that pinned commitment.
pub const OFFICIAL_HYBRID_RELEASE_COMMITMENT_HEX: Option<&str> = None;

pub const UPDATE_MANIFEST_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/xcr-org/xcr-apps/desktop-binaries/desktop-update.manifest",
    "https://github.com/xcr-org/xcr-apps/releases/latest/download/desktop-update.manifest",
    "https://raw.githubusercontent.com/xcr-org/xcr-credits/desktop-binaries/desktop-update.manifest",
    "https://github.com/xcr-org/xcr-credits/releases/latest/download/desktop-update.manifest",
];

/// Alias for [`UPDATE_MANIFEST_URLS`].
pub const MANIFEST_CANDIDATE_URLS: &[&str] = UPDATE_MANIFEST_URLS;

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

/// Short notice shown beside an update when its signed manifest names a required epoch.
pub fn required_epoch_notice(required_by_epoch: Option<u64>) -> Option<String> {
    required_by_epoch.map(|epoch| format!("Required before epoch {epoch}"))
}

pub fn pinned_release_pubkey() -> [u8; 32] {
    decode_hex_32(OFFICIAL_RELEASE_PUBKEY_HEX).expect("valid 64-hex pinned release public key")
}

pub fn pinned_hybrid_release_commitment() -> Option<[u8; 32]> {
    OFFICIAL_HYBRID_RELEASE_COMMITMENT_HEX
        .map(|h| decode_hex_32(h).expect("valid 64-hex pinned hybrid release commitment"))
}

/// `true` strictly on 64-bit x86 Windows, the only platform `windows_x86_64_url` targets.
#[inline]
pub const fn is_supported_windows_self_update_target() -> bool {
    cfg!(all(target_os = "windows", target_arch = "x86_64"))
}

/// Verifies a manifest against `classical_pk` (V1/V2, plus any present V3 signature) and, when
/// `hybrid_commitment` is pinned, requires a valid V3 `HybridSchnorr25519MlDsa65` signature.
pub fn verify_manifest_signatures(
    manifest: &DesktopUpdateManifest,
    classical_pk: &[u8; 32],
    hybrid_commitment: Option<&[u8; 32]>,
) -> bool {
    if !manifest.verify_signature(classical_pk) {
        return false;
    }
    if let Some(hc) = hybrid_commitment
        && !manifest.verify_v3_hybrid(hc)
    {
        return false;
    }
    true
}

/// Verifies both the manifest signatures and the downloaded binary SHA-256 hash.
pub fn verify_manifest_binary(
    manifest: &DesktopUpdateManifest,
    classical_pk: &[u8; 32],
    hybrid_commitment: Option<&[u8; 32]>,
    downloaded_bytes: &[u8],
) -> bool {
    if !manifest.verify_downloaded_binary(classical_pk, downloaded_bytes) {
        return false;
    }
    if let Some(hc) = hybrid_commitment
        && !manifest.verify_downloaded_binary_v3_hybrid(hc, downloaded_bytes)
    {
        return false;
    }
    true
}

/// Evaluates all candidate manifest fetch results and selects the cryptographically verified
/// manifest with the **highest `build_number > current_build`**.
pub fn select_best_newer_manifest<I>(
    candidate_texts: I,
    current_build: u64,
    classical_pk: &[u8; 32],
    hybrid_commitment: Option<&[u8; 32]>,
) -> Result<Option<DesktopUpdateManifest>, String>
where
    I: IntoIterator<Item = Result<String, String>>,
{
    let mut last_err = String::from("manifest unreachable");
    let mut any_valid_seen = false;
    let mut best_manifest: Option<DesktopUpdateManifest> = None;

    for item in candidate_texts {
        let txt = match item {
            Ok(t) => t,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let Some(manifest) = DesktopUpdateManifest::from_manifest_text(&txt) else {
            last_err = String::from("malformed update manifest");
            continue;
        };
        if !verify_manifest_signatures(&manifest, classical_pk, hybrid_commitment) {
            return Err(String::from(
                "SECURITY ALERT: rejected update manifest with invalid release signature",
            ));
        }
        any_valid_seen = true;
        if manifest.build_number > current_build
            && best_manifest
                .as_ref()
                .is_none_or(|b| manifest.build_number > b.build_number)
        {
            best_manifest = Some(manifest);
        }
    }

    if best_manifest.is_some() {
        Ok(best_manifest)
    } else if any_valid_seen {
        Ok(None)
    } else {
        Err(last_err)
    }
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

/// Fetches and cryptographically verifies all candidate `DesktopUpdateManifest` URLs, returning
/// the verified manifest with the highest `build_number > APP_BUILD_NUMBER`.
///
/// On non-`windows-x86_64` platforms, returns `Ok(None)` immediately so a Unix/macOS binary never
/// stages a Windows PE `.exe`.
pub fn fetch_verified_newer_manifest(
    app_dir: &Path,
) -> Result<Option<DesktopUpdateManifest>, String> {
    if !is_supported_windows_self_update_target() {
        return Ok(None);
    }
    let pk = pinned_release_pubkey();
    let hybrid_comm = pinned_hybrid_release_commitment();
    let tmp_manifest = app_dir.join(".update_check.manifest.tmp");
    let mut results = Vec::with_capacity(MANIFEST_CANDIDATE_URLS.len());

    for &url in MANIFEST_CANDIDATE_URLS {
        match silent_curl_download(url, &tmp_manifest, 12) {
            Ok(()) => match fs::read_to_string(&tmp_manifest) {
                Ok(txt) => results.push(Ok(txt)),
                Err(e) => results.push(Err(format!("read manifest failed: {e}"))),
            },
            Err(e) => results.push(Err(format!("{e}"))),
        }
        let _ = fs::remove_file(&tmp_manifest);
    }
    select_best_newer_manifest(results, APP_BUILD_NUMBER, &pk, hybrid_comm.as_ref())
}

/// Downloads the signed executable into `app_dir/staged-xcr-desktop.exe` and verifies
/// both its manifest signature(s) and full SHA-256 binary hash.
pub fn download_and_verify_staged_binary(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<PathBuf, String> {
    if !is_supported_windows_self_update_target() {
        return Err(String::from(
            "Windows x86_64 binary updates cannot be staged on this OS/architecture",
        ));
    }
    let pk = pinned_release_pubkey();
    let hybrid_comm = pinned_hybrid_release_commitment();
    if !verify_manifest_signatures(manifest, &pk, hybrid_comm.as_ref()) {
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
    if !verify_manifest_binary(manifest, &pk, hybrid_comm.as_ref(), &bytes) {
        let _ = fs::remove_file(&dl_tmp);
        return Err(String::from(
            "SECURITY ALERT: SHA-256 mismatch against signed manifest — update aborted",
        ));
    }

    let _ = fs::remove_file(&staged_final);
    fs::rename(&dl_tmp, &staged_final).map_err(|e| format!("stage rename failed: {e}"))?;
    Ok(staged_final)
}

/// Checks all manifest candidate URLs and stages a verified silent update on `windows-x86_64`
/// (returning `Ok(None)` safely on macOS/Linux).
#[allow(dead_code)]
pub fn check_and_stage_silent_update(
    app_dir: &Path,
) -> Result<Option<(DesktopUpdateManifest, PathBuf)>, String> {
    if !is_supported_windows_self_update_target() {
        return Ok(None);
    }
    let Some(manifest) = fetch_verified_newer_manifest(app_dir)? else {
        return Ok(None);
    };
    let staged = download_and_verify_staged_binary(app_dir, &manifest)?;
    Ok(Some((manifest, staged)))
}

/// Re-verifies the staged update right before installation (preventing TOCTOU tampering),
/// swaps `<target_exe>` -> `<target_exe>.<pid>.old` (or spawns a post-exit swapper if locked),
/// writes the new binary, and relaunches it.
pub fn apply_staged_update_and_relaunch(
    app_dir: &Path,
    manifest: &DesktopUpdateManifest,
) -> Result<(), String> {
    if !is_supported_windows_self_update_target() {
        return Err(String::from(
            "in-place Windows .exe self-update is only supported on windows-x86_64",
        ));
    }
    let pk = pinned_release_pubkey();
    let hybrid_comm = pinned_hybrid_release_commitment();
    let staged_path = app_dir.join("staged-xcr-desktop.exe");
    let bytes = fs::read(&staged_path).map_err(|e| format!("missing staged update: {e}"))?;
    if bytes.len() < 500_000
        || !bytes.starts_with(b"MZ")
        || !verify_manifest_binary(manifest, &pk, hybrid_comm.as_ref(), &bytes)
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
    use xcr_sdk::desktop_update::ReleaseProtocol;

    #[test]
    fn pinned_release_pubkey_is_valid_64_hex_and_stale_v0_3_0_url_removed() {
        let pk = pinned_release_pubkey();
        assert_ne!(pk, [0u8; 32]);
        for url in UPDATE_MANIFEST_URLS {
            assert!(
                !url.contains("v0.3.0-testnet"),
                "stale v0.3.0-testnet URL must not remain in candidate list: {url}"
            );
        }
    }

    #[test]
    fn required_epoch_notice_only_when_set() {
        assert_eq!(required_epoch_notice(None), None);
        assert_eq!(
            required_epoch_notice(Some(4_321)).as_deref(),
            Some("Required before epoch 4_321".replace('_', "").as_str())
        );
    }

    #[test]
    fn manifest_selection_checks_all_candidates_and_picks_highest_verified_build() {
        let seed = [0x44; 32];
        let url = "https://github.com/xcr-org/xcr-credits/releases/latest/download/xcr-desktop.exe";
        let exe = b"MZ\x90\x00-desktop-payload";

        let (m_old, pk, hc) = DesktopUpdateManifest::sign_v3_hybrid(
            &seed,
            "0.4.115.aaaaaaa",
            115,
            url,
            "older branch copy",
            exe,
            ReleaseProtocol::default(),
        );
        let (m_mid, _, _) = DesktopUpdateManifest::sign_v3_hybrid(
            &seed,
            "0.4.120.bbbbbbb",
            120,
            url,
            "newer release",
            exe,
            ReleaseProtocol::default(),
        );
        let (m_newest, _, _) = DesktopUpdateManifest::sign_v3_hybrid(
            &seed,
            "0.4.125.ccccccc",
            125,
            url,
            "newest release",
            exe,
            ReleaseProtocol::default(),
        );

        // Regression test: URL #1 serves build 115 (<= current 118), URL #2 serves build 125.
        // Must NOT stop early at URL #1 with Ok(None)!
        let chosen = select_best_newer_manifest(
            [
                Ok(m_old.to_manifest_text()),
                Err("timeout".into()),
                Ok(m_newest.to_manifest_text()),
                Ok(m_mid.to_manifest_text()),
            ],
            118,
            &pk,
            Some(&hc),
        )
        .unwrap()
        .expect("should find build 125 on later candidate URL");
        assert_eq!(chosen.build_number, 125);

        // When all valid manifests are <= current_build, returns Ok(None):
        let up_to_date = select_best_newer_manifest(
            [Err("404".into()), Ok(m_old.to_manifest_text())],
            118,
            &pk,
            Some(&hc),
        )
        .unwrap();
        assert_eq!(up_to_date, None);

        // Classical-only manifest is rejected when hybrid commitment is pinned:
        let (m_classical_only, _) =
            DesktopUpdateManifest::sign_for_binary(&seed, "0.4.130.ddddddd", 130, url, "v2", exe);
        let err = select_best_newer_manifest(
            [Ok(m_classical_only.to_manifest_text())],
            118,
            &pk,
            Some(&hc),
        )
        .unwrap_err();
        assert!(err.contains("SECURITY ALERT"), "{err}");
    }

    #[test]
    fn windows_target_guard_matches_compile_target() {
        assert_eq!(
            is_supported_windows_self_update_target(),
            cfg!(all(target_os = "windows", target_arch = "x86_64"))
        );
        #[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
        {
            let tmp = std::env::temp_dir();
            assert_eq!(fetch_verified_newer_manifest(&tmp), Ok(None));
            assert_eq!(check_and_stage_silent_update(&tmp), Ok(None));
        }
    }
}
