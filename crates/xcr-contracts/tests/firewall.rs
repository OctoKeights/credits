// SPDX-License-Identifier: Apache-2.0

//! Keeps the contract rules sealed off from the operating system.
//!
//! A rule that read a file, a socket, the clock or the random generator could give two honest
//! nodes two different answers. This test reads every source file of `xcr-contracts` and
//! `xcr-codec` and fails if one names such an API, and checks that neither crate depends on a
//! crate that could reach one on its behalf.

use std::fs;
use std::path::{Path, PathBuf};

/// Paths that reach outside the process, or make a result depend on when or where it runs.
const FORBIDDEN: &[&str] = &[
    "std::fs",
    "std::net",
    "std::process",
    "std::thread",
    "std::env",
    "std::io",
    "std::time",
    "std::path",
    "SystemTime",
    "Instant",
    "TcpStream",
    "UdpSocket",
    "os_random",
    "xcr_os_rng",
    "unsafe ",
];

/// Workspace crates a sealed crate may depend on.
const ALLOWED_DEPS: &[(&str, &[&str])] = &[
    ("xcr-codec", &[]),
    ("xcr-contracts", &["xcr-types", "xcr-crypto", "xcr-codec"]),
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn sealed_crates_name_no_operating_system_api() {
    let mut problems = Vec::new();
    for (name, _) in ALLOWED_DEPS {
        let mut files = Vec::new();
        rust_files(&crates_dir().join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "{name} has no source files");
        for file in files {
            let text = fs::read_to_string(&file).expect("read source file");
            // Unit tests may use the standard library freely; the rules above them may not.
            let rules = text.split("#[cfg(test)]").next().unwrap_or("");
            for (number, line) in rules.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for word in FORBIDDEN {
                    if line.contains(word) {
                        problems.push(format!("{}:{}: {word}", file.display(), number + 1));
                    }
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "sealed crates reach outside:\n{}",
        problems.join("\n")
    );
}

#[test]
fn sealed_crates_depend_only_on_sealed_or_pure_crates() {
    for (name, allowed) in ALLOWED_DEPS {
        let manifest =
            fs::read_to_string(crates_dir().join(name).join("Cargo.toml")).expect("read manifest");
        let deps = manifest
            .split("[dependencies]")
            .nth(1)
            .expect("dependencies table")
            .split("\n[")
            .next()
            .unwrap_or("");
        for line in deps.lines() {
            let Some((dep, _)) = line.split_once('=') else {
                continue;
            };
            let dep = dep.trim();
            assert!(allowed.contains(&dep), "{name} may not depend on {dep}");
        }
    }
}
