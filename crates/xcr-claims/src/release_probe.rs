//! A consistent claims ledger in a temporary directory, and the ledgers the check refuses.
//!
//! The real repository's ledger is not the subject. Each case is a few files under a temp
//! folder, removed before this returns.

use std::fs;
use std::path::Path;

use crate::{Ledger, Status, check, is_claim_id, launch_blockers, parse_ledger, readiness_report, claim_ids_in};

const GUIDE: &str = "\
# Guide

| # | Safeguard | Status |
| --- | --- | --- |
| 1 | Fees stay in the pool | Library only |
| 2 | Hedged signatures | By design |
";

const TEST_OK: &str = "\
/// Proves CLAIM-SAFE-02.
#[test]
fn hedged() {}
";

const LEDGER: &str = r#"# Claims

## CLAIM-SAFE-01: Fees stay in the pool
- status: planned
- launch: required
- proof: unit
- doc: docs/GUIDE.md | "Fees stay in the pool"

## CLAIM-SAFE-02: Hedged signatures
- status: active
- launch: required
- proof: unit
- doc: docs/GUIDE.md | "Hedged signatures"
- test: crates/a/src/lib.rs::hedged
"#;

/// The claims pre-sign report. `Err` names the decision that came out the wrong way.
pub fn release_probe() -> Result<Vec<String>, String> {
    let ids = id_lines()?;
    let parsed = parse_lines()?;
    let checked = check_lines()?;
    let report = report_lines()?;
    Ok(vec![
        "component xcr-claims id parse check report".to_owned(),
        ids,
        parsed,
        checked,
        report,
    ])
}

fn id_lines() -> Result<String, String> {
    for id in ["CLAIM-PRIV-01", "CLAIM-SAFE-09b", "CLAIM-A-00"] {
        if !is_claim_id(id) {
            return Err(format!("xcr-claims.id refused `{id}`"));
        }
    }
    for id in ["CLAIM-priv-01", "CLAIM-PRIV-1", "CLAIM-PRIV", "CLAIM-SAFE-09B", ""] {
        if is_claim_id(id) {
            return Err(format!("xcr-claims.id accepted `{id}`"));
        }
    }
    let found = claim_ids_in("a CLAIM-A-01, and CLAIM-B-02-\nCLAIM-C-03");
    if found
        != [
            (1, "CLAIM-A-01".to_owned()),
            (1, "CLAIM-B-02".to_owned()),
            (2, "CLAIM-C-03".to_owned()),
        ]
    {
        return Err(format!("xcr-claims.id mentions were {found:?}"));
    }
    if !Status::Active.vocabulary().contains(&"active")
        || Status::Active.vocabulary().contains(&"planned")
        || Status::Planned.as_str() != "planned"
    {
        return Err("xcr-claims.id a status word was filed under the wrong status".to_owned());
    }
    Ok("xcr-claims.id form_accepted form_refused mentions_kept status_words".to_owned())
}

fn parse_lines() -> Result<String, String> {
    let ledger = parse_ledger(LEDGER).map_err(|p| format!("xcr-claims.parse a consistent ledger: {p:?}"))?;
    if ledger.get("CLAIM-SAFE-02").is_none() || ledger.get("CLAIM-NOPE-99").is_some() {
        return Err("xcr-claims.parse a claim was looked up the wrong way".to_owned());
    }
    if parse_ledger("# Claims\n\n## Introduction\n\n## CLAIM-SAFE-01: One\n").is_err() {
        return Err("xcr-claims.parse a heading that is not a claim was refused".to_owned());
    }
    if parse_ledger("").map(|l| l.claims.len()) != Ok(0) {
        return Err("xcr-claims.parse an empty file was refused or invented a claim".to_owned());
    }
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n## CLAIM-SAFE-01: Two\n"),
        "appears twice",
        "a repeated claim",
    )?;
    refused(
        parse_ledger("## CLAIM-priv-01: No\n"),
        "is not a claim ID",
        "a lower-case claim id",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- status: maybe\n"),
        "unknown status",
        "an unknown status",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- launch: maybe\n"),
        "launch must be",
        "an unknown launch flag",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- proof: magic\n"),
        "unknown proof",
        "an unknown proof",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- doc: docs/GUIDE.md\n"),
        "doc must be",
        "a document with no anchor",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- doc: docs/GUIDE.md | \"no end\n"),
        "unterminated quote",
        "an unterminated quote",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- doc: docs/GUIDE.md | \"a\" | \"b\" | \"c\"\n"),
        "at most one status phrase",
        "three phrases",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- test: not-a-test\n"),
        "test must be",
        "a test that is not a path",
    )?;
    refused(
        parse_ledger("## CLAIM-SAFE-01: One\n- colour: blue\n"),
        "unknown field",
        "an unknown field",
    )?;
    let _ = ledger;
    Ok("xcr-claims.parse consistent_accepted malformed_refused".to_owned())
}

fn refused(result: Result<Ledger, Vec<String>>, needle: &str, what: &str) -> Result<(), String> {
    match result {
        Err(problems) if problems.iter().any(|p| p.contains(needle)) => Ok(()),
        Err(problems) => Err(format!("xcr-claims.parse {what}: {problems:?}")),
        Ok(_) => Err(format!("xcr-claims.parse accepted {what}")),
    }
}

fn check_lines() -> Result<String, String> {
    let clean = hold("ok", LEDGER, "crates/a/src/lib.rs", TEST_OK)?;
    clear(&clean, "a consistent ledger")?;

    let missing = missing_ledger()?;
    contain(&missing, "docs/CLAIMS.md", "a missing ledger")?;
    let empty = checked("empty", &[("docs/CLAIMS.md", "# Claims\n")])?;
    contain(&empty, "the ledger has no claims", "an empty ledger")?;

    let no_tests = LEDGER.replace("- test: crates/a/src/lib.rs::hedged\n", "");
    contain(
        &hold("no-tests", &no_tests, "crates/a/src/lib.rs", "fn unused() {}\n")?,
        "must name its tests",
        "an active claim with no tests",
    )?;
    let no_title = LEDGER.replace("## CLAIM-SAFE-01: Fees stay in the pool", "## CLAIM-SAFE-01:");
    contain(
        &hold("no-title", &no_title, "crates/a/src/lib.rs", TEST_OK)?,
        "the claim has no wording",
        "a claim with no wording",
    )?;
    let no_doc = LEDGER.replace("- doc: docs/GUIDE.md | \"Fees stay in the pool\"\n", "");
    contain(
        &hold("no-doc", &no_doc, "crates/a/src/lib.rs", TEST_OK)?,
        "no document makes this claim",
        "a claim no document makes",
    )?;
    let planned_tests = LEDGER.replacen(
        "- doc: docs/GUIDE.md | \"Fees stay in the pool\"\n",
        "- doc: docs/GUIDE.md | \"Fees stay in the pool\"\n- test: crates/a/src/lib.rs::hedged\n",
        1,
    );
    contain(
        &hold("planned-tests", &planned_tests, "crates/a/src/lib.rs", TEST_OK)?,
        "a planned claim names no tests",
        "a planned claim that names a test",
    )?;

    let active = LEDGER
        .replacen("- status: planned", "- status: active", 1)
        .replacen(
            "- doc: docs/GUIDE.md | \"Fees stay in the pool\"\n",
            "- doc: docs/GUIDE.md | \"Fees stay in the pool\"\n- test: crates/a/src/lib.rs::hedged\n",
            1,
        );
    contain(
        &hold("contradicts", &active, "crates/a/src/lib.rs", TEST_OK)?,
        "the ledger says active but the document says \"library only\"",
        "an active claim whose document says library only",
    )?;

    for (proof, good, bad) in [
        (
            "wiring",
            "crates/xcr-node/src/lib.rs",
            "crates/a/src/lib.rs",
        ),
        (
            "network",
            "crates/xcr-testnet/tests/net.rs",
            "crates/a/src/lib.rs",
        ),
        (
            "attack",
            "crates/a/tests/attack.rs",
            "crates/a/src/lib.rs",
        ),
        (
            "simulation",
            "crates/xcr-sim/tests/money.rs",
            "crates/a/src/lib.rs",
        ),
    ] {
        contain(
            &hold(
                &format!("{proof}-bad"),
                &ledger_proof(proof, bad),
                bad,
                TEST_OK,
            )?,
            &format!("needs a {proof} test"),
            &format!("a {proof} claim proved at the wrong layer"),
        )?;
        clear(
            &hold(
                &format!("{proof}-ok"),
                &ledger_proof(proof, good),
                good,
                TEST_OK,
            )?,
            &format!("a {proof} claim proved at that layer"),
        )?;
    }

    let gone = LEDGER.replace(
        "docs/GUIDE.md | \"Hedged signatures\"",
        "docs/GONE.md | \"Hedged signatures\"",
    );
    contain(
        &hold("gone", &gone, "crates/a/src/lib.rs", TEST_OK)?,
        "the document does not exist",
        "a missing document",
    )?;
    let quiet = GUIDE.replace("Hedged signatures", "Something else");
    contain(
        &checked(
            "anchor",
            &[
                ("docs/GUIDE.md", &quiet),
                ("docs/CLAIMS.md", LEDGER),
                ("crates/a/src/lib.rs", TEST_OK),
            ],
        )?,
        "no longer says",
        "a document that dropped the claim",
    )?;
    let phrase = LEDGER.replace(
        "\"Fees stay in the pool\"",
        "\"Fees stay in the pool\" | \"active\"",
    );
    contain(
        &hold("phrase", &phrase, "crates/a/src/lib.rs", TEST_OK)?,
        "is not wording for a planned claim",
        "a planned claim labelled active",
    )?;
    let unsaid = LEDGER.replace(
        "\"Fees stay in the pool\"",
        "\"Fees stay in the pool\" | \"planned\"",
    );
    contain(
        &hold("unsaid", &unsaid, "crates/a/src/lib.rs", TEST_OK)?,
        "does not say \"planned\"",
        "a phrase the document does not use",
    )?;
    let said = LEDGER.replace(
        "\"Fees stay in the pool\"",
        "\"Fees stay in the pool\" | \"library only\"",
    );
    clear(
        &hold("said", &said, "crates/a/src/lib.rs", TEST_OK)?,
        "a phrase the document uses",
    )?;

    contain(
        &hold(
            "no-fn",
            LEDGER,
            "crates/a/src/lib.rs",
            "#[test]\nfn other() {}\n",
        )?,
        "no such function",
        "a test that is not the named function",
    )?;
    contain(
        &hold(
            "not-test",
            LEDGER,
            "crates/a/src/lib.rs",
            "/// CLAIM-SAFE-02\nfn hedged() {}\n",
        )?,
        "is not a #[test]",
        "a function that is not a test",
    )?;
    contain(
        &hold(
            "unnamed",
            LEDGER,
            "crates/a/src/lib.rs",
            "#[test]\nfn hedged() {}\n",
        )?,
        "does not name CLAIM-SAFE-02",
        "a test that does not name its claim",
    )?;
    contain(
        &hold(
            "ignored",
            LEDGER,
            "crates/a/src/lib.rs",
            "/// CLAIM-SAFE-02\n#[test]\n#[ignore]\nfn hedged() {}\n",
        )?,
        "#[ignore]d",
        "an ignored test of an active claim",
    )?;
    contain(
        &hold(
            "missing-file",
            &LEDGER.replace("crates/a/src/lib.rs", "crates/missing.rs"),
            "crates/a/src/lib.rs",
            "fn unused() {}\n",
        )?,
        "the test file does not exist",
        "a missing test file",
    )?;

    let open_doc = format!("{GUIDE}\nA known weakness remains.\n");
    let open = format!(
        "{LEDGER}\n## CLAIM-ATK-01: A spoofed handshake is cheap\n- status: open\n- doc: docs/GUIDE.md | \"known weakness\"\n- test: crates/a/tests/attack.rs::spoof\n"
    );
    contain(
        &checked(
            "open",
            &[
                ("docs/GUIDE.md", &open_doc),
                ("docs/CLAIMS.md", &open),
                ("crates/a/src/lib.rs", TEST_OK),
                (
                    "crates/a/tests/attack.rs",
                    "/// CLAIM-ATK-01\n#[test]\nfn spoof() {}\n",
                ),
            ],
        )?,
        "must be #[ignore]d while the weakness is open",
        "an open weakness whose attack test runs",
    )?;
    clear(
        &checked(
            "open-ok",
            &[
                ("docs/GUIDE.md", &open_doc),
                ("docs/CLAIMS.md", &open),
                ("crates/a/src/lib.rs", TEST_OK),
                (
                    "crates/a/tests/attack.rs",
                    "/// CLAIM-ATK-01\n#[test]\n#[ignore = \"open weakness\"]\nfn spoof() {}\n",
                ),
            ],
        )?,
        "an ignored attack test of an open weakness",
    )?;

    let reserved_doc = format!("{GUIDE}\nThe format is reserved.\n");
    let reserved = format!(
        "{LEDGER}\n## CLAIM-FMT-01: A future format\n- status: reserved\n- doc: docs/GUIDE.md | \"is reserved\"\n- test: crates/a/src/lib.rs::hedged\n"
    );
    contain(
        &checked(
            "reserved",
            &[
                ("docs/GUIDE.md", &reserved_doc),
                ("docs/CLAIMS.md", &reserved),
                ("crates/a/src/lib.rs", TEST_OK),
            ],
        )?,
        "a reserved claim names no tests",
        "a reserved claim that names a test",
    )?;
    let needle = "- test: crates/a/src/lib.rs::hedged\n";
    let at = reserved
        .rfind(needle)
        .ok_or("xcr-claims.check the reserved fixture has no test line")?;
    let mut reserved_ok = reserved.clone();
    reserved_ok.replace_range(at..at + needle.len(), "");
    clear(
        &checked(
            "reserved-ok",
            &[
                ("docs/GUIDE.md", &reserved_doc),
                ("docs/CLAIMS.md", &reserved_ok),
                ("crates/a/src/lib.rs", TEST_OK),
            ],
        )?,
        "a reserved claim with no tests",
    )?;

    contain(
        &checked(
            "other-md",
            &[
                ("docs/GUIDE.md", GUIDE),
                ("docs/CLAIMS.md", LEDGER),
                ("docs/OTHER.md", "See CLAIM-SAFE-77.\n"),
                ("crates/a/src/lib.rs", TEST_OK),
            ],
        )?,
        "CLAIM-SAFE-77",
        "a document that cites an unknown claim",
    )?;
    let extra = format!("{TEST_OK}\n/// Also CLAIM-SAFE-02.\n#[test]\nfn extra() {{}}\n");
    contain(
        &hold("unlisted", LEDGER, "crates/a/src/lib.rs", &extra)?,
        "is not listed",
        "a test that names a claim without being listed",
    )?;
    let stray = format!("{TEST_OK}\n/// Proves CLAIM-SAFE-99.\n#[test]\nfn stray() {{}}\n");
    contain(
        &hold("stray", LEDGER, "crates/a/src/lib.rs", &stray)?,
        "CLAIM-SAFE-99",
        "a test that names an unknown claim",
    )?;
    let body = "/// Proves CLAIM-SAFE-02.\n#[test]\nfn hedged() {\n    let _ = \"CLAIM-SAFE-02\";\n}\n";
    clear(
        &hold("body", LEDGER, "crates/a/src/lib.rs", body)?,
        "a claim id in a function body",
    )?;
    let inactive = GUIDE.replace("By design", "inactive");
    clear(
        &checked(
            "inactive",
            &[
                ("docs/GUIDE.md", &inactive),
                ("docs/CLAIMS.md", LEDGER),
                ("crates/a/src/lib.rs", TEST_OK),
            ],
        )?,
        "the word inactive next to an active claim",
    )?;
    Ok("xcr-claims.check consistent_accepted empty_refused contradictory_refused layers_both_ways".to_owned())
}

fn ledger_proof(proof: &str, path: &str) -> String {
    LEDGER.replace(
        "- test: crates/a/src/lib.rs::hedged",
        &format!("- proof: {proof}\n- test: {path}::hedged"),
    )
}

fn report_lines() -> Result<String, String> {
    let ledger = parse_ledger(LEDGER).map_err(|p| format!("xcr-claims.report {p:?}"))?;
    let blockers = launch_blockers(&ledger);
    if blockers.len() != 1 || blockers[0].id != "CLAIM-SAFE-01" {
        return Err(format!(
            "xcr-claims.report launch blockers were {:?}",
            blockers.iter().map(|c| c.id.as_str()).collect::<Vec<_>>()
        ));
    }
    let report = readiness_report(&ledger);
    if !report.contains("**Not ready:**") {
        return Err("xcr-claims.report a blocked launch was ready".to_owned());
    }
    let ready = LEDGER.replace("## CLAIM-SAFE-01: Fees stay in the pool\n- status: planned\n- launch: required\n", "## CLAIM-SAFE-01: Fees stay in the pool\n- status: planned\n- launch: not required\n");
    let ready = parse_ledger(&ready).map_err(|p| format!("xcr-claims.report {p:?}"))?;
    if !launch_blockers(&ready).is_empty() || !readiness_report(&ready).contains("**Ready:**") {
        return Err("xcr-claims.report a launch with nothing required was blocked".to_owned());
    }
    Ok("xcr-claims.report blocked_when_required ready_when_nothing_required".to_owned())
}

fn hold(tag: &str, ledger: &str, test_path: &str, test_body: &str) -> Result<Vec<String>, String> {
    checked(
        tag,
        &[
            ("docs/GUIDE.md", GUIDE),
            ("docs/CLAIMS.md", ledger),
            (test_path, test_body),
        ],
    )
}

fn checked(tag: &str, files: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let dir = std::env::temp_dir().join(format!(
        "xcr-claims-probe-{tag}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("xcr-claims.check temp {tag}: {e}"))?;
    let result = write_and_check(&dir, tag, files);
    let _ = fs::remove_dir_all(&dir);
    result
}

fn write_and_check(dir: &Path, tag: &str, files: &[(&str, &str)]) -> Result<Vec<String>, String> {
    for (path, text) in files {
        let p = dir.join(path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("xcr-claims.check {tag} {path}: {e}"))?;
        }
        fs::write(&p, text).map_err(|e| format!("xcr-claims.check {tag} {path}: {e}"))?;
    }
    Ok(check(dir))
}

fn missing_ledger() -> Result<Vec<String>, String> {
    let dir = std::env::temp_dir().join(format!(
        "xcr-claims-probe-missing-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| format!("xcr-claims.check temp missing: {e}"))?;
    let problems = check(&dir);
    let _ = fs::remove_dir_all(&dir);
    Ok(problems)
}

fn contain(problems: &[String], needle: &str, what: &str) -> Result<(), String> {
    if problems.iter().any(|p| p.contains(needle)) {
        Ok(())
    } else {
        Err(format!("xcr-claims.check {what}: {problems:?}"))
    }
}

fn clear(problems: &[String], what: &str) -> Result<(), String> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("xcr-claims.check {what}: {problems:?}"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_release_probe_passes() {
        super::release_probe().unwrap();
    }
}
