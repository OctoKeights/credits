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

//! Keeps the contract rules sealed off from the operating system.
//!
//! A rule that read a file, a socket, the clock or the random generator could give two honest
//! nodes two different answers. This test reads every source file of the sealed crates
//! (`xcr-codec`, `xcr-contracts`, `xcr-wire`, `xcr-kernel`, `xcr-state` and `xcr-ops`) and
//! fails if one names such an API outside its tests, and checks that none depends on a crate
//! that could reach one on its behalf. The one rules-layer crate a sealed crate may use
//! without it being sealed, `xcr-stark`, may name such an API only on the lines listed in
//! `UNSEALED_RULE_DEPS`, each of which gives every node the same answer.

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

/// Plain values from `std::net` that a message may carry: an address is data, like a number.
/// Everything else under `std::net` opens a socket and stays forbidden.
const NET_VALUE_TYPES: &[&str] = &[
    "IpAddr",
    "Ipv4Addr",
    "Ipv6Addr",
    "SocketAddr",
    "SocketAddrV4",
    "SocketAddrV6",
];

/// Workspace crates a sealed crate may depend on.
const ALLOWED_DEPS: &[(&str, &[&str])] = &[
    ("xcr-codec", &[]),
    ("xcr-contracts", &["xcr-types", "xcr-crypto", "xcr-codec"]),
    (
        "xcr-wire",
        &[
            "xcr-types",
            "xcr-crypto",
            "xcr-codec",
            "xcr-contracts",
            "xcr-ponc",
            "xcr-consensus",
        ],
    ),
    (
        "xcr-kernel",
        &[
            "xcr-types",
            "xcr-crypto",
            "xcr-ponc",
            "xcr-consensus",
            "xcr-wire",
        ],
    ),
    (
        "xcr-state",
        &["xcr-types", "xcr-crypto", "xcr-codec", "xcr-contracts"],
    ),
    (
        "xcr-ops",
        &[
            "xcr-types",
            "xcr-crypto",
            "xcr-contracts",
            "xcr-consensus",
            "xcr-wire",
            "xcr-state",
            // Not sealed (see `UNSEALED_RULE_DEPS`): the pool's STARK proofs are a consensus
            // rule, and `xcr-stark` verifies them.
            "xcr-stark",
        ],
    ),
];

/// Rules-layer crates a sealed crate may depend on although they are not sealed themselves,
/// each with every line outside its tests that names a forbidden API, and why that line gives
/// every node the same answer. `unsealed_rule_deps_reach_outside_only_where_listed` fails if
/// such a crate names a forbidden API anywhere else, so the exception covers these lines and
/// nothing a later change adds.
///
/// `xcr-stark` (a dependency of `xcr-ops`, which verifies the shielded pool's proofs):
/// - `par.rs` spreads independent work over `std::thread` scoped threads and joins it in
///   order, so every helper returns exactly what the serial loop would. The number of threads
///   (`available_parallelism`) changes only how fast a result comes, never the result.
/// - `pq_reserves.rs` seeds the solvency *prover* with `xcr_crypto::os_random_32`, which
///   `xcr-crypto` (already allowed) exposes anyway. A proof's randomness is the prover's
///   secret; verifying it reads none, and `xcr-ops` only verifies.
const UNSEALED_RULE_DEPS: &[(&str, &[(&str, &str)])] = &[(
    "xcr-stark",
    &[
        ("par.rs", "std::thread::available_parallelism()"),
        ("par.rs", "std::thread::scope(|s| {"),
        ("par.rs", "let found = std::thread::scope(|s| {"),
        ("pq_reserves.rs", "xcr_crypto::os_random_32(),"),
    ],
)];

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

/// The directory that holds the files of the modules `file` declares with `mod x;`.
fn module_dir(file: &Path) -> PathBuf {
    let parent = file.parent().expect("file has a directory");
    match file.file_stem().and_then(|s| s.to_str()) {
        Some("lib" | "main" | "mod") => parent.to_path_buf(),
        Some(stem) => parent.join(stem),
        None => parent.to_path_buf(),
    }
}

/// Files that are only compiled for tests: those declared as `#[cfg(test)] mod x;`, and the
/// modules inside them.
fn test_only_files(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut test_only = Vec::new();
    for file in files {
        let text = fs::read_to_string(file).expect("read source file");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for pair in lines.windows(2) {
            let Some(name) = pair[1]
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(';'))
            else {
                continue;
            };
            if pair[0] == "#[cfg(test)]" {
                let dir = module_dir(file);
                test_only.push(dir.join(format!("{name}.rs")));
                test_only.push(dir.join(name));
            }
        }
    }
    test_only
}

/// The lines of `text` outside items marked `#[cfg(test)]`, with their line numbers.
fn rule_lines(text: &str) -> Vec<(usize, &str)> {
    let mut kept = Vec::new();
    let mut skipping = false;
    let mut depth = 0i64;
    let mut opened = false;
    for (number, line) in text.lines().enumerate() {
        if !skipping && line.trim() == "#[cfg(test)]" {
            (skipping, depth, opened) = (true, 0, false);
            continue;
        }
        if skipping {
            if line.trim_start().starts_with("#[") || line.trim_start().starts_with("//") {
                continue;
            }
            depth += line.matches('{').count() as i64 - line.matches('}').count() as i64;
            opened |= line.contains('{');
            if (opened && depth <= 0) || (!opened && line.trim_end().ends_with(';')) {
                skipping = false;
            }
            continue;
        }
        kept.push((number + 1, line));
    }
    kept
}

/// Whether every name `line` takes from `std::net` is a plain value type.
fn names_only_net_values(line: &str) -> bool {
    line.split("std::net::").skip(1).all(|rest| {
        let names = match rest.strip_prefix('{') {
            Some(list) => list.split('}').next().unwrap_or(""),
            None => rest
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or(""),
        };
        names
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .all(|n| NET_VALUE_TYPES.contains(&n))
    }) && line.matches("std::net").count() == line.matches("std::net::").count()
}

#[test]
fn sealed_crates_name_no_operating_system_api() {
    let mut problems = Vec::new();
    for (name, _) in ALLOWED_DEPS {
        let mut files = Vec::new();
        rust_files(&crates_dir().join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "{name} has no source files");
        let test_only = test_only_files(&files);
        for file in &files {
            // Tests may use the standard library freely; the rules they test may not.
            if test_only.iter().any(|t| file.starts_with(t)) {
                continue;
            }
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in rule_lines(&text) {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for word in FORBIDDEN {
                    if line.contains(word) && !(*word == "std::net" && names_only_net_values(line))
                    {
                        problems.push(format!("{}:{number}: {word}", file.display()));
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
fn the_net_value_exception_admits_addresses_only() {
    assert!(names_only_net_values("use std::net::SocketAddr;"));
    assert!(names_only_net_values(
        "use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};"
    ));
    assert!(!names_only_net_values(
        "use std::net::{SocketAddr, UdpSocket};"
    ));
    assert!(!names_only_net_values("use std::net::TcpListener;"));
    assert!(!names_only_net_values("use std::net;"));
    assert!(!names_only_net_values(
        "let s = std::net::UdpSocket::bind(a);"
    ));
}

#[test]
fn test_items_are_skipped_and_nothing_else() {
    let text = "use a;\n#[cfg(test)]\nmod tests {\n    use std::fs;\n}\npub use b;\n\
                #[cfg(test)]\nmod kit;\nuse std::fs;\n";
    let kept: Vec<&str> = rule_lines(text).into_iter().map(|(_, l)| l).collect();
    assert_eq!(kept, ["use a;", "pub use b;", "use std::fs;"]);
}

#[test]
fn unsealed_rule_deps_reach_outside_only_where_listed() {
    let mut problems = Vec::new();
    for (name, allowed) in UNSEALED_RULE_DEPS {
        assert!(
            ALLOWED_DEPS.iter().any(|(_, deps)| deps.contains(name)),
            "{name} is listed as an unsealed rule dependency but no sealed crate uses it"
        );
        let mut files = Vec::new();
        rust_files(&crates_dir().join(name).join("src"), &mut files);
        assert!(!files.is_empty(), "{name} has no source files");
        let test_only = test_only_files(&files);
        let mut seen = Vec::new();
        for file in &files {
            if test_only.iter().any(|t| file.starts_with(t)) {
                continue;
            }
            let file_name = file.file_name().and_then(|f| f.to_str()).unwrap_or("");
            let text = fs::read_to_string(file).expect("read source file");
            for (number, line) in rule_lines(&text) {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for word in FORBIDDEN {
                    if !line.contains(word) || (*word == "std::net" && names_only_net_values(line))
                    {
                        continue;
                    }
                    let listed = allowed
                        .iter()
                        .position(|&(f, l)| f == file_name && l == line.trim());
                    if let Some(index) = listed {
                        seen.push(index);
                    } else {
                        problems.push(format!("{}:{number}: {word}", file.display()));
                    }
                }
            }
        }
        for (index, entry) in allowed.iter().enumerate() {
            if !seen.contains(&index) {
                problems.push(format!("{name}: listed line no longer found: {entry:?}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "unsealed rule dependencies reach outside where not listed:\n{}",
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
