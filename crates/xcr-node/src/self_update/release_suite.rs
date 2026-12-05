//! The release suite: every pinned message, log record, state leaf, fee split and named
//! refusal, run by the binary itself before anyone signs it.
//!
//! The pins are compiled into this binary. A release candidate that computes a different byte
//! does not match them, so it cannot be signed. A case with no pin is not covered. The shadow
//! run still happens later, on each node's own ledger.

use xcr_types::Hash32;

use super::constitution::node_money_report;

/// The challenge the money-rule lines answer. It is fixed so those lines stay pinned.
pub const RELEASE_SUITE_CHALLENGE: Hash32 = Hash32([0x52; 32]);

fn money_lines() -> String {
    let mut text = node_money_report(&RELEASE_SUITE_CHALLENGE).join("\n");
    text.push('\n');
    text
}

/// Runs the suite. On success the text starts with `RELEASE_SUITE` lines and ends with
/// `RELEASE_SUITE_OK`.
pub fn run_release_suite() -> Result<String, String> {
    super::execute_local_self_check()?;
    let (rpc, p2p) = xcr_wire::check_pinned_messages()?;
    let (records, refused, leaves) = xcr_state::check_release_suite()?;
    let money = money_lines();
    let money_pin = include_str!("release_suite_money.txt");
    if money.replace("\r\n", "\n") != money_pin.replace("\r\n", "\n") {
        return Err(
            "money rules: this binary's fee splits or refusals differ from the pinned report"
                .to_owned(),
        );
    }
    let components = component_text()?;
    let component_pin = include_str!("release_suite_components.txt");
    if components.replace("\r\n", "\n") != component_pin.replace("\r\n", "\n") {
        let got = components.lines();
        let want = component_pin.lines();
        let mismatch = got.zip(want).enumerate().find(|(_, (g, w))| g != w);
        return Err(match mismatch {
            Some((i, (g, w))) => {
                format!(
                    "components: line {} changed\n pinned {w}\n actual {g}",
                    i + 1
                )
            }
            None => "components: a line was added or removed".to_owned(),
        });
    }
    Ok(format!(
        "RELEASE_SUITE rpc={rpc} p2p={p2p} wal={records} refused={refused} leaves={leaves} money={} components={}\nRELEASE_SUITE_OK\n",
        money.lines().count(),
        components.lines().count()
    ))
}

fn component_text() -> Result<String, String> {
    let mut text = super::component_probes::component_lines()?.join("\n");
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bless_money_pin() {
        if std::env::var_os("XCR_BLESS_VECTORS").is_none() {
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/self_update/release_suite_money.txt");
        std::fs::write(&path, money_lines()).expect("write money pin");
        let components = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/self_update/release_suite_components.txt");
        std::fs::write(&components, component_text().expect("components"))
            .expect("write components");
    }

    #[test]
    fn every_shipped_crate_and_module_is_named() {
        let report = include_str!("release_suite_components.txt");
        let manifest = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let mut shipped = false;
        for line in manifest.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                shipped = line == "[dependencies]";
            } else if shipped
                && let Some((name, _)) = line.split_once('=')
                && name.trim().starts_with("xcr-")
                && !report.contains(&format!("component {}", name.trim()))
            {
                panic!("{} has no release-suite line", name.trim());
            }
        }
        for (path, prefix) in [
            (concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs"), "node."),
            (
                concat!(env!("CARGO_MANIFEST_DIR"), "/src/mesh_node.rs"),
                "mesh.",
            ),
        ] {
            let source = std::fs::read_to_string(path).expect("read source");
            let mut cfg_test = false;
            for line in source.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("#[cfg(test)]") {
                    cfg_test = true;
                    continue;
                }
                if trimmed.is_empty() || trimmed.starts_with("//") {
                    continue;
                }
                let declared = trimmed
                    .strip_prefix("pub(crate) mod ")
                    .or_else(|| trimmed.strip_prefix("pub mod "))
                    .or_else(|| trimmed.strip_prefix("mod "));
                if let Some(rest) = declared
                    && !cfg_test
                    && let Some(name) = rest.strip_suffix(';')
                {
                    let covered = if name == "mesh_node" {
                        report.lines().any(|l| l.starts_with("mesh."))
                    } else {
                        report
                            .lines()
                            .any(|l| l.starts_with(&format!("{prefix}{name}")))
                    };
                    if !covered {
                        panic!("{prefix}{name} has no release-suite line");
                    }
                }
                cfg_test = false;
            }
        }
    }

    #[test]
    fn the_release_suite_matches_its_pins() {
        let report = run_release_suite().expect("release suite");
        assert!(report.contains("RELEASE_SUITE_OK"), "{report}");
        assert!(report.contains("refused="), "{report}");
    }
}
