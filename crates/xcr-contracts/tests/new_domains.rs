// SPDX-License-Identifier: Apache-2.0

//! Each signing domain added before genesis is hashed in exactly one place in the workspace.
//!
//! A signature is only as narrow as its digest's domain. If a second function hashed under one
//! of these domains, a signature made for one purpose could be read as one for another. This
//! test reads every crate's sources and fails if one of the domains below appears in code more
//! than once, or anywhere outside `xcr-contracts`.

use std::fs;
use std::path::{Path, PathBuf};

/// The domains, and the file of `xcr-contracts/src` that owns each.
const DOMAINS: &[(&str, &str)] = &[
    ("XCR.LANE.PAY.V2", "lanes_and_bundles.rs"),
    ("XCR.LANE.ADVANCE.V1", "lanes_and_bundles.rs"),
    ("XCR.RESTRICTED_KEY.BIND.V2", "restricted_keys.rs"),
    (
        "XCR.CANCELLABLE_SEND.COPILOT_REGISTER.V1",
        "cancel_copilot.rs",
    ),
    (
        "XCR.CANCELLABLE_SEND.COPILOT_CANCEL.V1",
        "cancel_copilot.rs",
    ),
    ("XCR.CHECK.METERED.V1", "metered_checks.rs"),
    ("XCR.CHECK.METER_READING.V1", "metered_checks.rs"),
    ("XCR.CHECK.METERED_CASH.V1", "metered_checks.rs"),
    ("XCR.CHECK.METERED_CANCEL.V1", "metered_checks.rs"),
    ("XCR.CHECK.METER_KEY.V1", "metered_checks.rs"),
    (
        "XCR.GROUP_PLEDGE.MILESTONE_CREATE.V1",
        "milestone_pledges.rs",
    ),
    ("XCR.GROUP_PLEDGE.VETO.V1", "milestone_pledges.rs"),
    ("XCR.GROUP_PLEDGE.VETO_WITHDRAW.V1", "milestone_pledges.rs"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n != "target") {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn each_new_domain_is_hashed_in_one_place() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    assert!(files.len() > 50, "the workspace sources were not found");
    let this_file = Path::new(file!()).file_name().expect("file name");
    for (domain, owner) in DOMAINS {
        let quoted = format!("\"{domain}\"");
        let mut uses = Vec::new();
        for file in &files {
            if file.file_name() == Some(this_file) {
                continue;
            }
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in text.lines().enumerate() {
                if !line.trim_start().starts_with("//") && line.contains(&quoted) {
                    uses.push(format!("{}:{}", file.display(), number + 1));
                }
            }
        }
        assert_eq!(uses.len(), 1, "{domain} is used at: {uses:?}");
        let expected = Path::new("xcr-contracts").join("src").join(owner);
        assert!(
            uses[0].contains(&*expected.to_string_lossy()),
            "{domain} is hashed in {} instead of {owner}",
            uses[0]
        );
    }
}

#[test]
fn no_new_domain_differs_from_another_only_by_case() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut all = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("read source file");
        for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for piece in line.split('"').skip(1).step_by(2) {
                if piece.starts_with("XCR.") && piece.contains(".V") {
                    all.push(piece.to_owned());
                }
            }
        }
    }
    for (domain, _) in DOMAINS {
        let same = all
            .iter()
            .filter(|d| d.eq_ignore_ascii_case(domain))
            .count();
        assert_eq!(same, 1, "{domain}");
    }
}
