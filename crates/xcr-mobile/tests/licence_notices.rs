//! Keeps `assets/licences.txt` (Settings → Open-source licences) in step with what the iOS and
//! Android builds actually ship: every third-party crate, and the fonts and icons `xcr-ui`
//! embeds (`xcr_ui::BUNDLED_ASSETS`).
//!
//! The check runs with every `cargo test`. It fails when a phone build gains, loses or updates a
//! third-party crate. Then regenerate the file and commit it:
//!
//! ```text
//! XCR_UPDATE_LICENCES=1 cargo test -p xcr-mobile --test licence_notices
//! ```
//!
//! Regenerating copies each crate's licence files from the local cargo registry. `cargo tree`
//! downloads any crate that isn't there yet.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use xcr_mobile::licences;

/// The phone builds. Their `cfg` sets cover every architecture of each OS.
const TARGETS: &[&str] = &[
    "aarch64-apple-ios",
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "x86_64-linux-android",
];

/// When a crate offers a choice of licences, the first of these it offers is the one used.
/// Shorter, simpler notices come first.
const PREFERENCE: &[&str] = &[
    "MIT",
    "Zlib",
    "ISC",
    "0BSD",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Apache-2.0",
    "Unlicense",
    "CC0-1.0",
    "BSL-1.0",
    "Unicode-3.0",
    "MPL-2.0",
    "OFL-1.1",
    "Ubuntu-font-1.0",
];

const MIT_BODY: &str =
    "Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Package {
    name: String,
    version: String,
    licence: String,
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn asset_path() -> PathBuf {
    crate_dir().join("assets/licences.txt")
}

/// Every third-party crate compiled into a phone build. Proc-macros, and whatever only they
/// use, run while compiling and aren't shipped, so they're left out.
fn shipped_packages() -> BTreeSet<Package> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut out = BTreeSet::new();
    for target in TARGETS {
        let o = Command::new(&cargo)
            .current_dir(crate_dir().join("../.."))
            .args([
                "tree",
                "--locked",
                "-p",
                "xcr-mobile-platform",
                "--target",
                target,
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
            "cargo tree failed for {target}:\n{}",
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
            if pkg.contains("(proc-macro)") {
                skip_below = Some(depth);
                continue;
            }
            // Workspace crates carry their path: "xcr-sdk v0.4.0 (D:\…)".
            if pkg.contains('(') {
                continue;
            }
            let (name, version) = pkg.trim().split_once(" v").expect("name vX.Y.Z");
            out.insert(Package {
                name: name.to_owned(),
                version: version.to_owned(),
                licence: licence.trim().to_owned(),
            });
        }
    }
    // Fonts and icons `xcr-ui` embeds aren't crates, so `cargo tree` doesn't see them.
    for asset in xcr_ui::BUNDLED_ASSETS {
        out.insert(Package {
            name: asset.name.to_owned(),
            version: asset.version.to_owned(),
            licence: asset.licence.to_owned(),
        });
    }
    out
}

/// Picks one licence from each `OR` choice: `(MIT OR Apache-2.0) AND ISC` → `[MIT, ISC]`.
fn used_under(expr: &str) -> Vec<&'static str> {
    expr.split(" AND ")
        .map(|part| {
            let options: Vec<&str> = part
                .trim()
                .trim_matches(|c| c == '(' || c == ')')
                .split(" OR ")
                .flat_map(|o| o.split('/'))
                .map(str::trim)
                .collect();
            *PREFERENCE
                .iter()
                .find(|p| options.contains(p))
                .unwrap_or_else(|| {
                    panic!("no known licence in `{part}` of `{expr}`; add it to PREFERENCE")
                })
        })
        .collect()
}

/// Which licences a file holds, by its name or else by its wording.
fn kinds(file_name: &str, body: &str) -> BTreeSet<&'static str> {
    let name = file_name.to_ascii_lowercase();
    let by_name: &[(&str, &[&'static str])] = &[
        ("unlicense", &["Unlicense"]),
        ("mit", &["MIT"]),
        ("apache", &["Apache-2.0"]),
        ("zlib", &["Zlib"]),
        ("bsd", &["BSD-2-Clause", "BSD-3-Clause"]),
        ("isc", &["ISC"]),
        ("unicode", &["Unicode-3.0"]),
        ("boost", &["BSL-1.0"]),
        ("bsl", &["BSL-1.0"]),
        ("mpl", &["MPL-2.0"]),
        ("ofl", &["OFL-1.1"]),
        ("ufl", &["Ubuntu-font-1.0"]),
        ("cc0", &["CC0-1.0"]),
    ];
    let named: BTreeSet<_> = by_name
        .iter()
        .filter(|(k, _)| name.contains(k))
        .flat_map(|(_, v)| v.iter().copied())
        .collect();
    if !named.is_empty() {
        return named;
    }
    let text = body.to_ascii_lowercase();
    let by_text: &[(&str, &[&'static str])] = &[
        ("permission is hereby granted, free of charge", &["MIT"]),
        ("apache license", &["Apache-2.0"]),
        (
            "redistribution and use in source and binary forms",
            &["BSD-2-Clause", "BSD-3-Clause"],
        ),
        (
            "permission to use, copy, modify, and/or distribute",
            &["ISC", "0BSD"],
        ),
        ("provided 'as-is'", &["Zlib"]),
        ("unicode, inc.", &["Unicode-3.0"]),
        ("unicode license", &["Unicode-3.0"]),
        ("boost software license", &["BSL-1.0"]),
        ("mozilla public license", &["MPL-2.0"]),
        ("this is free and unencumbered software", &["Unlicense"]),
        ("cc0", &["CC0-1.0"]),
        ("sil open font license", &["OFL-1.1"]),
        ("ubuntu font licence", &["Ubuntu-font-1.0"]),
    ];
    by_text
        .iter()
        .filter(|(k, _)| text.contains(k))
        .flat_map(|(_, v)| v.iter().copied())
        .collect()
}

/// Line endings unified, trailing spaces and surrounding blank lines removed.
fn normalise(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let joined = lines.join("\n");
    let out = joined.trim_matches('\n').to_owned();
    assert!(
        !out.lines().any(|l| l.starts_with("@@ ")),
        "licence text has a line starting with the record marker"
    );
    out
}

fn registry_dir(pkg: &Package) -> PathBuf {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(
                std::env::var_os("USERPROFILE")
                    .or_else(|| std::env::var_os("HOME"))
                    .expect("home directory"),
            )
            .join(".cargo")
        });
    let wanted = format!("{}-{}", pkg.name, pkg.version);
    std::fs::read_dir(home.join("registry/src"))
        .expect("cargo registry sources")
        .flatten()
        .map(|index| index.path().join(&wanted))
        .find(|p| p.is_dir())
        .unwrap_or_else(|| panic!("{wanted} isn't in the cargo registry; run `cargo fetch` first"))
}

/// Licence files at the crate root, in `LICENSES/`, and font licences in `fonts/`.
fn licence_files(dir: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for sub in ["", "LICENSES", "fonts"] {
        let Ok(entries) = std::fs::read_dir(dir.join(sub)) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().filter(|e| e.path().is_file()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            let wanted = match sub {
                "fonts" => lower.ends_with(".txt"),
                "LICENSES" => true,
                _ => [
                    "license",
                    "licence",
                    "copying",
                    "notice",
                    "unlicense",
                    "copyright",
                ]
                .iter()
                .any(|p| lower.starts_with(p)),
            };
            if !wanted {
                continue;
            }
            let Ok(body) = std::fs::read_to_string(e.path()) else {
                continue;
            };
            let rel = if sub.is_empty() {
                name
            } else {
                format!("{sub}/{name}")
            };
            out.push((rel, body));
        }
    }
    out
}

/// The crate's authors from its `Cargo.toml`, without email addresses.
fn authors(dir: &Path, pkg: &Package) -> String {
    let toml = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default();
    let names: Vec<String> = toml
        .split_once("authors = [")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(list, _)| {
            list.split('"')
                .skip(1)
                .step_by(2)
                .map(|a| a.split('<').next().unwrap_or(a).trim().to_owned())
                .filter(|a| !a.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if names.is_empty() {
        format!("the {} developers", pkg.name)
    } else {
        names.join(", ")
    }
}

/// The licence texts a crate needs, chosen per [`used_under`]. A licence the crate ships no
/// file for is written out from its standard text and the crate's authors.
fn texts_for(pkg: &Package) -> Vec<String> {
    if let Some(asset) = xcr_ui::BUNDLED_ASSETS
        .iter()
        .find(|a| a.name == pkg.name && a.version == pkg.version)
    {
        return vec![normalise(asset.notice)];
    }
    let chosen = used_under(&pkg.licence);
    let dir = registry_dir(pkg);
    let mut picked = Vec::new();
    let mut covered = BTreeSet::new();
    for (rel, body) in licence_files(&dir) {
        let file_name = rel.rsplit('/').next().unwrap_or(&rel);
        let found = kinds(file_name, &body);
        let is_font = rel.starts_with("fonts/");
        let is_notice = file_name.to_ascii_lowercase().starts_with("notice");
        let relevant = found.iter().any(|k| chosen.contains(k));
        if is_font || relevant || (is_notice && chosen.contains(&"Apache-2.0")) {
            picked.push(normalise(&body));
            covered.extend(
                found
                    .into_iter()
                    .filter(|k| chosen.contains(k))
                    .filter(|k| !is_font || matches!(*k, "OFL-1.1" | "Ubuntu-font-1.0")),
            );
        }
    }
    for missing in chosen.iter().filter(|k| !covered.contains(*k)) {
        let who = authors(&dir, pkg);
        let text = match *missing {
            "MIT" => format!("Copyright (c) {who}\n\n{MIT_BODY}"),
            "Apache-2.0" => {
                let terms = licences::APP_STORE_LICENCE
                    .split("END OF TERMS AND CONDITIONS")
                    .next()
                    .unwrap();
                format!("Copyright {who}\n\n{}END OF TERMS AND CONDITIONS", terms)
            }
            // Public-domain dedications ask for no notice; say where the code comes from anyway.
            "CC0-1.0" => format!(
                "{} is dedicated to the public domain by {who} under CC0 1.0 Universal:\n\
                 https://creativecommons.org/publicdomain/zero/1.0/",
                pkg.name
            ),
            "Unlicense" => format!(
                "{} is released into the public domain by {who} under the Unlicense:\n\
                 https://unlicense.org/",
                pkg.name
            ),
            other => panic!(
                "{} {} is used under {other} but ships no {other} licence file; add its text",
                pkg.name, pkg.version
            ),
        };
        picked.push(normalise(&text));
    }
    picked
}

fn write_notices(packages: &BTreeSet<Package>) {
    let mut texts: Vec<String> = Vec::new();
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = String::from(
        "# Open-source licences in Credits Mobile (iOS and Android builds).\n\
         # Generated by `XCR_UPDATE_LICENCES=1 cargo test -p xcr-mobile --test licence_notices`.\n\
         # Don't edit by hand.\n",
    );
    for pkg in packages {
        let mut refs = Vec::new();
        for text in texts_for(pkg) {
            let id = *ids.entry(text.clone()).or_insert_with(|| {
                texts.push(text);
                texts.len() - 1
            });
            if !refs.contains(&id) {
                refs.push(id);
            }
        }
        let refs: Vec<String> = refs.iter().map(usize::to_string).collect();
        out.push_str(&format!(
            "@@ crate {} {} | {} | {} | {}\n",
            pkg.name,
            pkg.version,
            pkg.licence,
            used_under(&pkg.licence).join(" AND "),
            refs.join(" ")
        ));
    }
    for (i, text) in texts.iter().enumerate() {
        out.push_str(&format!("@@ text {i}\n{text}\n"));
    }
    std::fs::write(asset_path(), out).expect("write licences.txt");
}

#[test]
fn used_under_picks_one_licence_per_choice() {
    assert_eq!(used_under("MIT OR Apache-2.0"), ["MIT"]);
    assert_eq!(used_under("MIT/Apache-2.0"), ["MIT"]);
    assert_eq!(
        used_under("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"),
        ["MIT"]
    );
    assert_eq!(used_under("Apache-2.0 OR BSD-3-Clause"), ["BSD-3-Clause"]);
    assert_eq!(used_under("(MIT OR Apache-2.0) AND ISC"), ["MIT", "ISC"]);
    assert_eq!(used_under("Apache-2.0 AND MIT"), ["Apache-2.0", "MIT"]);
    assert_eq!(
        used_under("(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0"),
        ["MIT", "OFL-1.1", "Ubuntu-font-1.0"]
    );
}

#[test]
fn bundled_notices_match_the_phone_builds() {
    let shipped = shipped_packages();
    if std::env::var_os("XCR_UPDATE_LICENCES").is_some() {
        write_notices(&shipped);
    }
    let text = std::fs::read_to_string(asset_path()).expect("read licences.txt");
    let bundled = licences::parse(&text).expect("licences.txt parses");
    let listed: BTreeSet<Package> = bundled
        .components
        .iter()
        .map(|c| Package {
            name: c.name.clone(),
            version: c.version.clone(),
            licence: c.licence.clone(),
        })
        .collect();
    let missing: Vec<_> = shipped.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&shipped).collect();
    assert!(
        missing.is_empty() && gone.is_empty(),
        "assets/licences.txt is out of date. Run\n  \
         XCR_UPDATE_LICENCES=1 cargo test -p xcr-mobile --test licence_notices\n\
         and commit the result.\nNot listed: {missing:#?}\nNo longer shipped: {gone:#?}"
    );
    for c in &bundled.components {
        assert_eq!(
            c.used_under,
            used_under(&c.licence).join(" AND "),
            "{}",
            c.name
        );
    }
}
