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

//! The install scripts pin the same release authority as the Rust code, so pinning the key in
//! one place and not the other fails here.

use std::path::Path;

use xcr_release::{
    OFFICIAL_RELEASE_AUTHORITY_KEY_HEX, OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, ReleaseAuthority,
};

fn repo_file(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The value of `NAME="..."` (shell) or `$Name = "..."` (PowerShell) in `script`.
fn pinned(script: &str, name: &str) -> String {
    let line = script
        .lines()
        .find(|l| {
            let l = l.trim_start_matches('$');
            l.starts_with(name) && l[name.len()..].trim_start().starts_with('=')
        })
        .unwrap_or_else(|| panic!("no {name} in the script"));
    let value = line.split_once('=').unwrap().1.trim();
    value.trim_matches('"').to_owned()
}

/// Every script pins exactly the authority compiled into the code, so pinning the key in
/// `release_authority.rs` without the scripts (or the other way round) fails here. Once the key
/// is pinned, a script must also pin the verifier: it refuses to install without one.
#[test]
fn the_install_scripts_pin_the_official_release_authority() {
    let official_is_pinned = ReleaseAuthority::official().commitment() != &[0u8; 32];
    for (path, classical, authority, verifier) in [
        (
            "scripts/install.sh",
            "RELEASE_CLASSICAL_KEY",
            "RELEASE_AUTHORITY_KEY",
            &["VERIFIER_TAG", "VERIFIER_SHA256"][..],
        ),
        (
            "scripts/redeploy-testnet-node.sh",
            "RELEASE_CLASSICAL_KEY",
            "RELEASE_AUTHORITY_KEY",
            &[
                "VERIFIER_TAG",
                "VERIFIER_SHA256_X86_64",
                "VERIFIER_SHA256_AARCH64",
            ][..],
        ),
        (
            "scripts/install.ps1",
            "ReleaseClassicalKey",
            "ReleaseAuthorityKey",
            &["VerifierTag", "VerifierSha256"][..],
        ),
    ] {
        let script = repo_file(path);
        assert_eq!(
            pinned(&script, classical),
            OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
            "{path}: {classical}"
        );
        assert_eq!(
            pinned(&script, authority),
            OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
            "{path}: {authority}"
        );
        for name in verifier {
            let value = pinned(&script, name);
            if name.contains("ha256") && !value.is_empty() {
                assert!(
                    value.len() == 64
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "{path}: {name} must be 64 lower-case hex"
                );
            }
            if official_is_pinned {
                assert!(
                    !value.is_empty(),
                    "{path}: the release authority is pinned, so {name} must be too (docs/RELEASE_AND_OPERATIONS.md, \"Signed release archives\")"
                );
            }
        }
    }
}

/// Runs `script` with `sh` and `settings`, in a fresh home folder, against an empty release
/// folder (no manifest, no archive, nothing to verify a signature with). Returns the exit
/// status, what it printed, and whether it installed anything.
#[cfg(target_os = "linux")]
fn run_unpinned(script: &str, settings: &[(&str, &str)]) -> (Option<i32>, String, bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = std::env::temp_dir().join(format!(
        "xcr-unsigned-mainnet-{}-{}",
        std::process::id(),
        settings
            .iter()
            .map(|(k, v)| format!("{k}{v}"))
            .collect::<String>()
            .replace(|c: char| !c.is_ascii_alphanumeric(), "")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let (home, release, installed) = (dir.join("home"), dir.join("release"), dir.join("bin"));
    for d in [&home, &release] {
        std::fs::create_dir_all(d).unwrap();
    }
    let out = std::process::Command::new("sh")
        .arg(root.join(script))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("XCR_RELEASE_URL", format!("file://{}", release.display()))
        .env("XCR_INSTALL_DIR", &installed)
        .env("XCR_RELEASES_DIR", dir.join("releases"))
        .env("XCR_PORT", "1")
        .envs(settings.iter().copied())
        .output()
        .expect("run sh");
    let anything = installed.exists()
        || dir.join("releases").read_dir().is_ok_and(|mut d| {
            d.any(|e| e.is_ok_and(|e| !e.file_name().to_string_lossy().starts_with('.')))
        });
    let _ = std::fs::remove_dir_all(&dir);
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code(), text, anything)
}

/// Proves CLAIM-REL-04: until the release authority is pinned in an install script, it has no
/// signature to verify, and then it refuses a Mainnet install outright (exit status 1, nothing
/// installed): asked for the mainnet channel, for a tag without "testnet" in it (the rule
/// release.yml uses for a Mainnet release), or, for the validator script, a node that starts on
/// Mainnet. Testnet installs go ahead with a warning and the `.sha256` check
/// (scripts/test-install-scripts.sh tests those end to end).
#[cfg(target_os = "linux")]
#[test]
fn unsigned_mainnet_installs_are_refused() {
    let official_is_pinned = ReleaseAuthority::official().commitment() != &[0u8; 32];
    if official_is_pinned {
        // Pinned, every install needs a verified signature; test-install-scripts.sh covers it.
        return;
    }
    let refusal = "Mainnet is installed only with a verified release";
    for settings in [
        &[("XCR_CHANNEL", "mainnet")][..],
        &[("XCR_VERSION", "v1.0.0")][..],
    ] {
        let (code, text, installed) = run_unpinned("scripts/install.sh", settings);
        assert_eq!(code, Some(1), "install.sh {settings:?}: {text}");
        assert!(text.contains(refusal), "install.sh {settings:?}: {text}");
        assert!(!installed, "install.sh {settings:?} installed something");
    }
    let refusal = "a Mainnet node is installed or updated only with a verified release";
    for settings in [
        &[("XCR_CHANNEL", "mainnet")][..],
        &[("XCR_RELEASE", "v1.0.0")][..],
        &[("XCR_NODE_ARGS", "peer --mainnet --bind 127.0.0.1:1")][..],
        &[("XCR_NODE_ARGS", "peer --network mainnet --bind 127.0.0.1:1")][..],
    ] {
        let (code, text, installed) = run_unpinned("scripts/redeploy-testnet-node.sh", settings);
        assert_eq!(code, Some(1), "redeploy {settings:?}: {text}");
        assert!(text.contains(refusal), "redeploy {settings:?}: {text}");
        assert!(!installed, "redeploy {settings:?} installed something");
    }
    // The PowerShell installer has the same rule (it can't run here; Windows CI has no test
    // release to run it against).
    let ps1 = repo_file("scripts/install.ps1");
    for rule in [
        "if ($Channel -eq \"mainnet\") { Stop-UnsignedMainnet",
        "if ($Tag -and $Tag -notlike \"*testnet*\") { Stop-UnsignedMainnet",
        "if ($ResolvedTag -notlike \"*testnet*\") { Stop-UnsignedMainnet",
    ] {
        assert!(ps1.contains(rule), "install.ps1 must keep: {rule}");
    }
}
