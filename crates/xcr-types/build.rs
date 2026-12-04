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

//! Compile-time artifact version resolver (`<major>.<minor>.<build>.<short_sha>`, e.g. `0.4.113.fe2b71f`).
//!
//! Reads the sequential `BUILD_NUMBER` from the workspace root and resolves the 7-character
//! lowercase Git commit SHA directly from `.git/` (or `XCR_GIT_SHA` / `GITHUB_SHA`), so every
//! compiled artifact (`xcr-desktop`, `xcr-node`, `xcr-cli`, `xcr-gateway`) maps
//! deterministically to its exact source commit without external shell dependencies.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn is_valid_hex_prefix(s: &str, min_len: usize) -> bool {
    s.len() >= min_len && s.bytes().take(min_len).all(|b| b.is_ascii_hexdigit())
}

fn resolve_git_dir(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        if let Some(rest) = raw.trim().strip_prefix("gitdir:") {
            let p = PathBuf::from(rest.trim());
            return Some(if p.is_absolute() {
                p
            } else {
                repo_root.join(p)
            });
        }
    }
    None
}

fn resolve_short_git_sha(repo_root: &Path) -> String {
    println!("cargo:rerun-if-env-changed=XCR_GIT_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    for var in ["XCR_GIT_SHA", "GITHUB_SHA"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if is_valid_hex_prefix(trimmed, 7) {
                return trimmed[..7].to_ascii_lowercase();
            }
        }
    }

    if let Some(git_dir) = resolve_git_dir(repo_root) {
        let head_path = git_dir.join("HEAD");
        println!("cargo:rerun-if-changed={}", head_path.display());

        let packed_path = git_dir.join("packed-refs");
        if packed_path.exists() {
            println!("cargo:rerun-if-changed={}", packed_path.display());
        }

        if let Ok(head_raw) = fs::read_to_string(&head_path) {
            let head = head_raw.trim();
            if let Some(ref_rel) = head.strip_prefix("ref:") {
                let ref_name = ref_rel.trim();
                let loose_ref_path = git_dir.join(ref_name);
                println!("cargo:rerun-if-changed={}", loose_ref_path.display());

                if let Ok(sha_raw) = fs::read_to_string(&loose_ref_path) {
                    let sha = sha_raw.trim();
                    if is_valid_hex_prefix(sha, 7) {
                        return sha[..7].to_ascii_lowercase();
                    }
                }

                if let Ok(packed) = fs::read_to_string(&packed_path) {
                    for line in packed.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                            continue;
                        }
                        if let Some((sha, name)) = line.split_once(' ')
                            && name.trim() == ref_name
                            && is_valid_hex_prefix(sha, 7)
                        {
                            return sha[..7].to_ascii_lowercase();
                        }
                    }
                }
            } else if is_valid_hex_prefix(head, 7) {
                return head[..7].to_ascii_lowercase();
            }
        }
    }

    String::from("0000000")
}

fn resolve_build_number(repo_root: &Path) -> u64 {
    println!("cargo:rerun-if-env-changed=XCR_BUILD_NUMBER");
    let build_file = repo_root.join("BUILD_NUMBER");
    println!("cargo:rerun-if-changed={}", build_file.display());

    if let Ok(override_val) = env::var("XCR_BUILD_NUMBER")
        && let Ok(n) = override_val.trim().parse::<u64>()
    {
        return n;
    }

    fs::read_to_string(&build_file)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(1)
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(&manifest_dir);

    let build_num = resolve_build_number(repo_root);
    let short_sha = resolve_short_git_sha(repo_root);
    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("0.4.0"));
    let core_ver = pkg_ver.split(['+', '-']).next().unwrap_or(&pkg_ver);
    let mut parts = core_ver.split('.');
    let major = parts.next().unwrap_or("0");
    let minor = parts.next().unwrap_or("4");
    let series_semver = format!("{major}.{minor}");
    let full_version = format!("{series_semver}.{build_num}.{short_sha}");

    println!("cargo:rustc-env=XCR_SEMVER_VERSION={series_semver}");
    println!("cargo:rustc-env=XCR_COMPUTED_GIT_SHA={short_sha}");
    println!("cargo:rustc-env=XCR_FULL_VERSION={full_version}");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let generated = format!(
        "/// Monotonic sequential build counter embedded from workspace `BUILD_NUMBER`.\npub const BUILD_NUMBER: u64 = {build_num};\n"
    );
    fs::write(out_dir.join("version_meta.rs"), generated).expect("write version_meta.rs");
}
