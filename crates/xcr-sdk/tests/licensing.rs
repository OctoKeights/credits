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

//! Verifies workspace licensing invariants for `Apache-2.0` + `TRADEMARK.md`.
//!
//! Every `cargo test` checks from the live Cargo dependency graph and root policy files that:
//! - every crate in this workspace declares `Apache-2.0` (`license.workspace = true`);
//! - every third-party runtime dependency (if any are ever added) has a licence compatible with
//!   shipping under `Apache-2.0` and in mobile app stores; and
//! - `LICENSE`, `LICENSING.md`, and `TRADEMARK.md` are present, consistent with `Apache-2.0`,
//!   and free of stale `AGPL` references.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

/// Licences whose terms allow shipping the code inside an Apache-2.0 or app-store build.
/// A crate qualifies when every `AND` part of its licence offers at least one of these.
const PERMISSIVE: &[&str] = &[
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "BSL-1.0",
    "CC0-1.0",
    "Unlicense",
    "OFL-1.1",
    "Ubuntu-font-1.0",
];

const OUR_LICENCE: &str = "Apache-2.0";

const WORKSPACE_ROOT_CRATES: &[&str] = &[
    "xcr-cli",
    "xcr-node",
    "xcr-sdk",
    "xcr-bench-fuzz",
    "xcr-claims",
    "xcr-sim",
    "xcr-testnet",
];

#[derive(Default)]
struct Graph {
    /// Our crates: name and licence.
    ours: BTreeSet<(String, String)>,
    /// Third-party crates that are shipped: `name version` and licence.
    third_party: BTreeSet<(String, String)>,
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The crates `packages` pull into a build across all targets. Proc-macros, and anything only
/// they use, run while compiling and aren't shipped, so they're left out.
fn graph(packages: &[&str]) -> Graph {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut g = Graph::default();
    for package in packages {
        let o = Command::new(&cargo)
            .current_dir(root())
            .args([
                "tree",
                "--locked",
                "-p",
                package,
                "--target",
                "all",
                "-e",
                "normal",
                "--no-dedupe",
                "--prefix",
                "depth",
                "--format",
                "{p}|{l}",
            ])
            .output()
            .expect("run cargo tree");
        assert!(
            o.status.success(),
            "cargo tree -p {package} --target all failed:\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let mut skip_below: Option<usize> = None;
        for line in String::from_utf8(o.stdout).unwrap().lines() {
            let digits = line
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(line.len());
            let depth: usize = line[..digits].parse().expect("depth prefix");
            if skip_below.is_some_and(|d| depth > d) {
                continue;
            }
            skip_below = None;
            let (pkg, licence) = line[digits..].split_once('|').expect("{p}|{l}");
            let (pkg, licence) = (pkg.trim(), licence.trim().to_owned());
            if pkg.contains("(proc-macro)") {
                skip_below = Some(depth);
                continue;
            }
            let (name, rest) = pkg.split_once(" v").expect("name vX.Y.Z");
            // Our crates carry their path: "xcr-sdk v0.5.1 (D:\…)".
            if rest.contains('(') {
                g.ours.insert((name.to_owned(), licence));
            } else {
                g.third_party.insert((format!("{name} {rest}"), licence));
            }
        }
    }
    g
}

/// True when every `AND` part of `expr` offers a licence from [`PERMISSIVE`].
fn permissive(expr: &str) -> bool {
    !expr.trim().is_empty()
        && expr.split(" AND ").all(|part| {
            part.trim()
                .trim_matches(|c| c == '(' || c == ')')
                .split(" OR ")
                .flat_map(|o| o.split('/'))
                .any(|o| PERMISSIVE.contains(&o.trim()))
        })
}

fn check_set(what: &str, g: &Graph) {
    assert!(!g.ours.is_empty(), "no crates found for {what}");
    let wrong: Vec<_> = g.ours.iter().filter(|(_, l)| l != OUR_LICENCE).collect();
    assert!(
        wrong.is_empty(),
        "{what} must be {OUR_LICENCE} (use `license.workspace = true`): {wrong:?}"
    );
    let blocked: Vec<_> = g
        .third_party
        .iter()
        .filter(|(_, l)| !permissive(l))
        .collect();
    assert!(
        blocked.is_empty(),
        "these dependencies of {what} have licences that don't allow shipping them under \
         Apache-2.0 or in app stores. Replace them, or have their licences reviewed and add \
         them to PERMISSIVE:\n{blocked:#?}"
    );
}

#[test]
fn permissive_reads_spdx_choices() {
    assert!(permissive("MIT OR Apache-2.0"));
    assert!(permissive("MIT/Apache-2.0"));
    assert!(permissive("(MIT OR Apache-2.0) AND Unicode-3.0"));
    assert!(permissive(
        "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"
    ));
    assert!(!permissive("GPL-3.0-only"));
    assert!(!permissive("AGPL-3.0-or-later"));
    assert!(!permissive("MIT AND GPL-2.0-or-later"));
    assert!(permissive("GPL-2.0-only OR MIT"));
    assert!(!permissive("MPL-2.0"));
    assert!(!permissive(""));
}

#[test]
fn workspace_crates_and_policy_docs_are_apache_2_0() {
    let ws = graph(WORKSPACE_ROOT_CRATES);
    check_set("workspace crates", &ws);
    assert_eq!(
        ws.ours.len(),
        27,
        "expected all 27 core workspace crates in dependency closure, got: {:?}",
        ws.ours
    );

    let repo_root = root();
    assert!(
        !repo_root.join("LICENSE-APACHE").exists(),
        "duplicate LICENSE-APACHE should not exist when LICENSE is Apache-2.0"
    );

    let license = std::fs::read_to_string(repo_root.join("LICENSE")).expect("read LICENSE");
    assert!(license.contains("Apache License"));
    assert!(license.contains("Version 2.0, January 2004"));

    for doc_name in [
        "LICENSING.md",
        "TRADEMARK.md",
        "CONTRIBUTING.md",
        "README.md",
    ] {
        let content = std::fs::read_to_string(repo_root.join(doc_name))
            .unwrap_or_else(|e| panic!("read {doc_name}: {e}"));
        assert!(
            content.contains("Apache-2.0"),
            "{doc_name} must reference Apache-2.0"
        );
        assert!(
            !content.contains("AGPL"),
            "{doc_name} still contains a stale AGPL reference"
        );
    }
}
