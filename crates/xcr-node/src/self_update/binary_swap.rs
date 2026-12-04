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

//! Replacing the running binary, and going back to the previous one if the new one does not
//! start.

use super::*;

/// Checks `<data_dir>/update_boot_guard.txt` at daemon startup: if a newly swapped binary crashed
/// twice before reaching the healthy mesh loop (`mark_boot_healthy`), automatically restores
/// `<exe>.prev` and re-execs so a faulty build self-heals without human SSH!
pub fn check_startup_boot_watchdog(data_dir: &Path) -> io::Result<bool> {
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    let Ok(raw) = fs::read_to_string(&guard_path) else {
        return Ok(false);
    };
    let mut target_build = 0u64;
    let mut prev_exe = PathBuf::new();
    let mut attempts = 0u32;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "target_build" => target_build = v.trim().parse().unwrap_or(0),
                "prev_exe" => prev_exe = PathBuf::from(v.trim()),
                "attempts" => attempts = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    if attempts >= 2 && prev_exe.exists() {
        let cur_exe = canonical_node_exe(&env::current_exe()?);
        eprintln!(
            "[self-update] WATCHDOG ROLLBACK: build {target_build} failed startup {attempts} times; restoring {}",
            prev_exe.display()
        );
        let rolled_aside = cur_exe.with_extension("failed");
        let _ = fs::remove_file(&rolled_aside);
        let _ = fs::rename(&cur_exe, &rolled_aside);
        fs::copy(&prev_exe, &cur_exe)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cur_exe, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_file(&guard_path);
        return Ok(true);
    }
    let next_raw = format!(
        "target_build={target_build}\nprev_exe={}\nattempts={}\n",
        prev_exe.display(),
        attempts.saturating_add(1)
    );
    fs::write(&guard_path, next_raw)?;
    Ok(false)
}

/// Clears `update_boot_guard.txt` once the node has replayed its WAL, bound its UDP port, and
/// entered the healthy mesh event loop.
pub fn mark_boot_healthy(data_dir: &Path) {
    let guard_path = data_dir.join(BOOT_GUARD_FILE);
    if guard_path.exists() {
        let _ = fs::remove_file(&guard_path);
        eprintln!(
            "[self-update] Build {} verified healthy in live mesh; boot watchdog disarmed.",
            xcr_types::BUILD_NUMBER
        );
    }
}

pub(super) fn canonical_node_exe(cur: &Path) -> PathBuf {
    if let (Some(dir), Some(name)) = (cur.parent(), cur.file_name().and_then(|n| n.to_str()))
        && let Some(stripped) = name.strip_suffix(".prev")
    {
        return dir.join(stripped);
    }
    cur.to_path_buf()
}

/// Reads the staged binary at `staged_bin` and returns its bytes only if it is what `manifest`
/// signs for this machine and newer than `current_build`: the build number must be higher (no
/// downgrade, and no re-install of the running build), the manifest must carry an artifact for
/// this OS and CPU, and the whole file must have that artifact's length, SHA-256 and chunk root.
///
/// The swap writes these checked bytes, not the file again, so a file changed on disk after it
/// was staged (or between this check and the copy) is never installed.
pub fn verified_staged_binary(
    staged_bin: &Path,
    manifest: &NodeReleaseManifest,
    current_build: u64,
) -> io::Result<Vec<u8>> {
    let refuse = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
    if manifest.build_number <= current_build {
        return Err(refuse(format!(
            "build {} is not newer than the running build {current_build}",
            manifest.build_number
        )));
    }
    let target = PlatformTarget::current()
        .ok_or_else(|| refuse("this machine has no release target".to_owned()))?;
    let art = manifest.artifacts.get(&target).ok_or_else(|| {
        refuse(format!(
            "build {} has no binary for {}",
            manifest.build_number,
            target.as_str()
        ))
    })?;
    let bytes = fs::read(staged_bin)?;
    if !art.verify_complete_binary(&bytes) {
        return Err(refuse(format!(
            "{} is not the binary build {} signs for {}",
            staged_bin.display(),
            manifest.build_number,
            target.as_str()
        )));
    }
    Ok(bytes)
}

/// Atomically swaps `staged_bin` over the current `xcr-node` executable (preserving `<exe>.prev`
/// and arming `update_boot_guard.txt`) and, strictly on `TestnetBeta` when `practice_network_run`
/// increments, backs up `<data_dir>` while preserving `node_identity.bin`, `miner.wallet`,
/// `peers.txt`, and `releases/`.
pub fn stage_atomic_binary_swap(
    network: NetworkProfile,
    data_dir: &Path,
    staged_bin: &Path,
    manifest: &NodeReleaseManifest,
) -> io::Result<PathBuf> {
    // 0. The staged file again, in full, against the signed manifest, before anything changes.
    let bytes = verified_staged_binary(staged_bin, manifest, xcr_types::BUILD_NUMBER)?;

    // 1. Practice-network run auto-migration (NEVER on Mainnet!):
    if network == NetworkProfile::TestnetBeta && manifest.practice_network_run > network.run() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let backup_dir = data_dir.with_file_name(format!(
            "{}-run{}-backup-{ts}",
            data_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("testnet-data"),
            network.run()
        ));
        eprintln!(
            "[self-update] Practice network run {} -> {}: backing up {} to {}",
            network.run(),
            manifest.practice_network_run,
            data_dir.display(),
            backup_dir.display()
        );
        fs::create_dir_all(&backup_dir)?;
        if let Ok(entries) = fs::read_dir(data_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let fname = entry.file_name();
                let name_s = fname.to_string_lossy();
                if matches!(
                    name_s.as_ref(),
                    "node_identity.bin" | "miner.wallet" | "peers.txt" | "releases"
                ) {
                    if p.is_file() {
                        let _ = fs::copy(&p, backup_dir.join(&fname));
                    }
                    continue;
                }
                let _ = fs::rename(&p, backup_dir.join(&fname));
            }
        }
    }

    // 2. Backup `<exe>` -> `<exe>.prev` and atomically place `staged_bin` at `<exe>`:
    let cur_exe = canonical_node_exe(&env::current_exe()?);
    let prev_exe = if let Some(ext) = cur_exe.extension().and_then(|e| e.to_str()) {
        cur_exe.with_extension(format!("{ext}.prev"))
    } else {
        cur_exe.with_extension("prev")
    };
    let _ = fs::remove_file(&prev_exe);
    fs::rename(&cur_exe, &prev_exe)?;
    if let Err(e) = fs::write(&cur_exe, &bytes) {
        // Restore immediately if copy fails!
        let _ = fs::rename(&prev_exe, &cur_exe);
        return Err(e);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cur_exe, fs::Permissions::from_mode(0o755));
    }

    // 3. Arm boot-health watchdog so startup failure auto-rolls back to `prev_exe`:
    let guard_txt = format!(
        "target_build={}\nprev_exe={}\nattempts=0\n",
        manifest.build_number,
        prev_exe.display()
    );
    fs::write(data_dir.join(BOOT_GUARD_FILE), guard_txt)?;
    Ok(cur_exe)
}

/// Replaces the current process with `new_exe` carrying identical CLI arguments (must be called
/// *after* `UdpQuicEndpoint` and `PersistentLedger` have been dropped so sockets & locks are closed!).
pub fn exec_or_spawn_updated_node(new_exe: &Path) -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = Command::new(new_exe).args(&args).exec();
        Err(err)
    }
    #[cfg(not(unix))]
    {
        Command::new(new_exe).args(&args).spawn()?;
        Ok(())
    }
}
