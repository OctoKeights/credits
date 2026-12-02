//! Keeps `LICENSING.md` true as crates move, split and gain dependencies.
//!
//! The two exceptions in `LICENSING.md` cover crates by rule: the **app crates** are compiled
//! into Credits Mobile for iOS or Android, and the **SDK crates** are what `xcr-sdk` needs to
//! build. Every `cargo test` recomputes both sets from the dependency graph and checks that:
//!
//! - the lists in `LICENSING.md` match. If not, regenerate them and commit the result:
//!   `XCR_UPDATE_LICENSING=1 cargo test -p xcr-sdk --test licensing`;
//! - every one of our crates in either set is `AGPL-3.0-or-later`, so the exceptions are ours to
//!   give; and
//! - every third-party crate shipped with either set can be distributed under Apache-2.0
//!   terms, so the exceptions can actually be used.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

const PHONE_TARGETS: &[&str] = &[
    "aarch64-apple-ios",
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "x86_64-linux-android",
];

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

const OUR_LICENCE: &str = "AGPL-3.0-or-later";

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

/// The crates `package` pulls into a build for `target`. Proc-macros, and anything only they
/// use, run while compiling and aren't shipped, so they're left out.
fn graph(package: &str, targets: &[&str]) -> Graph {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut g = Graph::default();
    for target in targets {
        let o = Command::new(&cargo)
            .current_dir(root())
            .args([
                "tree",
                "--locked",
                "-p",
                package,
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
            "cargo tree -p {package} --target {target} failed:\n{}",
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
            // Our crates carry their path: "xcr-sdk v0.4.0 (D:\…)".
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

fn names(g: &Graph) -> String {
    g.ours
        .iter()
        .map(|(n, _)| format!("`{n}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Replaces the text between `<!-- {key}:start -->` and `<!-- {key}:end -->`.
fn with_block(doc: &str, key: &str, body: &str) -> String {
    let start = format!("<!-- {key}:start -->");
    let end = format!("<!-- {key}:end -->");
    let (head, rest) = doc
        .split_once(&start)
        .unwrap_or_else(|| panic!("{start} missing"));
    let (_, tail) = rest
        .split_once(&end)
        .unwrap_or_else(|| panic!("{end} missing"));
    format!("{head}{start}\n{body}\n{end}{tail}")
}

fn check_set(what: &str, g: &Graph) {
    assert!(!g.ours.is_empty(), "no crates found for the {what}");
    let wrong: Vec<_> = g.ours.iter().filter(|(_, l)| l != OUR_LICENCE).collect();
    assert!(
        wrong.is_empty(),
        "the {what} must be {OUR_LICENCE} (use `license.workspace = true`): {wrong:?}"
    );
    let blocked: Vec<_> = g
        .third_party
        .iter()
        .filter(|(_, l)| !permissive(l))
        .collect();
    assert!(
        blocked.is_empty(),
        "these dependencies of the {what} have licences that don't allow shipping them under \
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
    assert!(!permissive("MIT AND GPL-2.0-or-later"));
    assert!(permissive("GPL-2.0-only OR MIT"));
    assert!(!permissive("MPL-2.0"));
    assert!(!permissive(""));
}

#[test]
fn licensing_md_matches_the_dependency_graph() {
    let sdk = graph("xcr-sdk", &["all"]);
    check_set("SDK crates", &sdk);

    let path = root().join("LICENSING.md");
    let doc = std::fs::read_to_string(&path).expect("read LICENSING.md");
    let has_mobile = root()
        .join("crates/xcr-mobile-platform/Cargo.toml")
        .exists();
    let fresh = if has_mobile {
        let app = graph("xcr-mobile-platform", PHONE_TARGETS);
        check_set("app crates", &app);
        with_block(
            &with_block(&doc, "app-crates", &names(&app)),
            "sdk-crates",
            &names(&sdk),
        )
    } else {
        with_block(&doc, "sdk-crates", &names(&sdk))
    };
    if std::env::var_os("XCR_UPDATE_LICENSING").is_some() {
        std::fs::write(&path, &fresh).expect("write LICENSING.md");
        return;
    }
    // Compare without line endings, which git may change on checkout.
    let norm = |s: &str| s.lines().map(str::trim_end).collect::<Vec<_>>().join("\n");
    assert!(
        norm(&doc) == norm(&fresh),
        "LICENSING.md lists crates the exceptions no longer match. Run\n  \
         XCR_UPDATE_LICENSING=1 cargo test -p xcr-sdk --test licensing\n\
         and commit the result.\nSDK crates now: {}",
        names(&sdk)
    );
}
