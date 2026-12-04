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
