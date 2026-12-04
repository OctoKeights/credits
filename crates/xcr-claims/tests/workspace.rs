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

//! Claims about the workspace itself: no third-party crates, how many crates there are, and which
//! of them may use `unsafe` code.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn members() -> Vec<String> {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let start = manifest.find("members = [").expect("workspace members");
    let end = start + manifest[start..].find(']').unwrap();
    manifest[start..end]
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"crates/"))
        .map(|l| l.trim_end_matches("\",").trim_end_matches('"').to_owned())
        .collect()
}

/// Proves CLAIM-INV-05: `Cargo.lock` lists no third-party crate, and every document that counts
/// the workspace's crates gives the true number.
#[test]
fn the_workspace_has_no_third_party_crates_and_the_documents_count_it_right() {
    let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
    let external: Vec<&str> = lock.lines().filter(|l| l.starts_with("source =")).collect();
    assert!(
        external.is_empty(),
        "third-party crates in Cargo.lock: {external:?}"
    );
    let packages = lock.matches("[[package]]").count();
    let members = members();
    assert_eq!(
        packages,
        members.len(),
        "Cargo.lock packages are exactly the workspace"
    );
    for dir in fs::read_dir(root().join("crates")).unwrap().flatten() {
        let name = dir.file_name().to_string_lossy().into_owned();
        if dir.path().join("Cargo.toml").exists() {
            assert!(members.contains(&name), "{name} is not a workspace member");
        }
    }
    let n = members.len();
    for (doc, phrase) in [
        (
            "README.md",
            format!("**{n} crates in this core repository**"),
        ),
        ("docs/SECURITY.md", format!("All {n} crates in `xcr-core`")),
        (
            "docs/LONG_TERM_SUSTAINABILITY.md",
            format!("All {n} crates in `xcr-core`"),
        ),
        (
            "docs/RELEASE_AND_OPERATIONS.md",
            format!("{n} crates, no external"),
        ),
        ("docs/BLUEPRINT.md", format!("{n} Rust crates with")),
        // A line break may fall inside the phrase.
        ("LICENSING.md", format!("only the {n} workspace crates")),
    ] {
        let text = fs::read_to_string(root().join(doc))
            .unwrap()
            .replace("\r\n", "\n")
            .replace('\n', " ");
        assert!(text.contains(&phrase), "{doc} must say \"{phrase}\"");
    }
}

/// Proves CLAIM-INV-06: every crate forbids `unsafe` code except the two that call the operating
/// system and `xcr-secrets`, which denies it and allows it on its Windows access-control module
/// only; and the README counts them right.
#[test]
fn only_the_two_operating_system_crates_may_use_unsafe_code() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    assert!(manifest.contains("unsafe_code = \"forbid\""));
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    for name in members() {
        let toml = fs::read_to_string(root().join("crates").join(&name).join("Cargo.toml"))
            .unwrap()
            .replace("\r\n", "\n");
        if toml.contains("unsafe_code = \"allow\"") {
            allowed.push(name);
        } else if toml.contains("unsafe_code = \"deny\"") {
            denied.push(name);
        } else {
            assert!(
                toml.contains("[lints]\nworkspace = true"),
                "{name} must take the workspace lints"
            );
        }
    }
    allowed.sort();
    assert_eq!(allowed, ["xcr-gpu-sys", "xcr-os-rng"]);
    assert_eq!(denied, ["xcr-secrets"]);
    // In `xcr-secrets` exactly two items allow it: the Windows module of `owner_only`, and
    // `wipe` (volatile writes that wipe secrets from memory).
    let owner_only = fs::read_to_string(root().join("crates/xcr-secrets/src/owner_only.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    assert!(owner_only.contains("#[cfg(windows)]\n#[allow(unsafe_code)]\nmod windows_acl;"));
    let lib = fs::read_to_string(root().join("crates/xcr-secrets/src/lib.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    assert!(lib.contains("#[allow(unsafe_code)]\npub mod wipe;"));
    let mut dirs = vec![root().join("crates/xcr-secrets/src")];
    let mut allows = 0;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let text = fs::read_to_string(&path).unwrap();
                allows += text.matches("#[allow(unsafe_code)]").count();
                assert!(
                    !text.contains("#![allow(unsafe_code)]"),
                    "{}",
                    path.display()
                );
            }
        }
    }
    assert_eq!(
        allows, 2,
        "xcr-secrets allows unsafe code on two modules only: owner_only::windows_acl and wipe"
    );
    let allowed = [allowed, denied].concat();
    let n = members().len();
    let readme = fs::read_to_string(root().join("README.md")).unwrap();
    let phrase = format!("forbidden in {} of the {n} crates", n - allowed.len());
    assert!(readme.contains(&phrase), "README must say \"{phrase}\"");
}
