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

//! The claims ledger (`docs/CLAIMS.md`) and the check that ties it to the documents and the tests
//! (`docs/TESTING.md` §1).
//!
//! Every factual promise the documents make about Credits has an ID such as `CLAIM-PRIV-01`, a
//! status, the places in the documents that make it, and, when it is active, the tests that prove
//! it. [`check`] fails when:
//!
//! - an active claim names no test, or names a test that does not exist, is not a `#[test]`, is
//!   ignored, or does not mention the claim's ID next to it;
//! - an active claim is proven only at a weaker layer than it needs (for example a safeguard with
//!   unit tests but no test that drives the node);
//! - a test or a document mentions a claim ID that is not in the ledger, or a test tags a claim
//!   without being listed under it;
//! - a document's wording about a claim's status disagrees with the ledger.
//!
//! Whether the named tests pass is checked by `cargo test --workspace` itself, which runs them.
//! Because every document reference states the status wording it must contain, a claim's status
//! cannot change in the ledger without the document changing in the same commit.
//!
//! The crate has no dependencies, so that the check stays readable and cannot be weakened by a
//! change elsewhere in the workspace.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Where the ledger lives, relative to the repository root.
pub const LEDGER_PATH: &str = "docs/CLAIMS.md";

/// What a claim's status is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// The code does it today, and tests prove it.
    Active,
    /// Agreed and to be built; the documents must say it is not active yet.
    Planned,
    /// A slot or format is kept for it, with no date to switch it on.
    Reserved,
    /// A known weakness that is not fixed yet. Its attack test is ignored and expected to fail.
    Open,
}

impl Status {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "planned" => Some(Self::Planned),
            "reserved" => Some(Self::Reserved),
            "open" => Some(Self::Open),
            _ => None,
        }
    }

    /// The wording a document may use for this status. Matching ignores case, `*` and backticks.
    pub fn vocabulary(self) -> &'static [&'static str] {
        match self {
            Self::Active => &["active", "by design"],
            Self::Planned => &[
                "planned",
                "library only",
                "not yet active",
                "not active yet",
                "being built",
            ],
            Self::Reserved => &["reserved"],
            Self::Open => &["open weakness", "known weakness"],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Planned => "planned",
            Self::Reserved => "reserved",
            Self::Open => "open",
        }
    }
}

/// The weakest kind of test that can prove a claim (`docs/TESTING.md` §2 to §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// Any test.
    Unit,
    /// At least one test drives the real node (`crates/xcr-node`) or the sealed consensus kernel
    /// it judges shares and seals with (`crates/xcr-kernel`).
    Wiring,
    /// At least one test runs a network of real nodes (`crates/xcr-testnet`).
    Network,
    /// At least one test attempts the attack (a test file whose path contains `attack`).
    Attack,
    /// At least one long-horizon simulation (`crates/xcr-sim`).
    Simulation,
}

impl Proof {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "unit" => Some(Self::Unit),
            "wiring" => Some(Self::Wiring),
            "network" => Some(Self::Network),
            "attack" => Some(Self::Attack),
            "simulation" => Some(Self::Simulation),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Wiring => "wiring",
            Self::Network => "network",
            Self::Attack => "attack",
            Self::Simulation => "simulation",
        }
    }

    fn satisfied_by(self, test_path: &str) -> bool {
        match self {
            Self::Unit => true,
            Self::Wiring => {
                test_path.starts_with("crates/xcr-node/")
                    || test_path.starts_with("crates/xcr-kernel/")
            }
            Self::Network => test_path.starts_with("crates/xcr-testnet/"),
            Self::Attack => test_path.contains("attack"),
            Self::Simulation => test_path.starts_with("crates/xcr-sim/"),
        }
    }
}

/// A place in the documents that makes a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocRef {
    /// Path from the repository root.
    pub path: String,
    /// Text that appears in the paragraph, list item or table row that makes the claim.
    pub anchor: String,
    /// The status wording that block must contain. When absent, a non-active claim's block must
    /// contain some wording for its status, and an active claim's block must contain none for any
    /// other status.
    pub phrase: Option<String>,
}

/// A test that proves a claim: `path::function`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestRef {
    pub path: String,
    pub function: String,
}

impl fmt::Display for TestRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.path, self.function)
    }
}

/// One entry of the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub id: String,
    pub title: String,
    pub status: Status,
    /// Mainnet ships only when every launch claim is active (`docs/TESTING.md`, launch readiness).
    pub launch: bool,
    pub proof: Proof,
    pub docs: Vec<DocRef>,
    pub tests: Vec<TestRef>,
    /// Line of the claim's heading in the ledger, from 1.
    pub line: usize,
}

/// The parsed ledger.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    pub claims: Vec<Claim>,
}

impl Ledger {
    pub fn get(&self, id: &str) -> Option<&Claim> {
        self.claims.iter().find(|c| c.id == id)
    }
}

/// Whether `id` has the form `CLAIM-AREA-NN`, with an optional lower-case letter suffix.
pub fn is_claim_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("CLAIM-") else {
        return false;
    };
    let Some((area, num)) = rest.split_once('-') else {
        return false;
    };
    let num = num
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .unwrap_or(num);
    !area.is_empty()
        && area.bytes().all(|b| b.is_ascii_uppercase())
        && num.len() >= 2
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// Every claim ID mentioned in `text`, with the line it is on (from 1).
pub fn claim_ids_in(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let mut rest = line;
        while let Some(at) = rest.find("CLAIM-") {
            let tail = &rest[at..];
            let end = tail
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .unwrap_or(tail.len());
            let id = tail[..end].trim_end_matches('-');
            out.push((n + 1, id.to_owned()));
            rest = &tail[end.max(6)..];
        }
    }
    out
}

fn quoted(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c == '|' || c.is_whitespace());
        if rest.is_empty() {
            break;
        }
        let Some(body) = rest.strip_prefix('"') else {
            return Err(format!("expected a quoted string at `{rest}`"));
        };
        let Some(end) = body.find('"') else {
            return Err(format!("unterminated quote at `{rest}`"));
        };
        out.push(body[..end].to_owned());
        rest = &body[end + 1..];
    }
    Ok(out)
}

/// Parses the ledger. Problems are reported as `CLAIMS.md:line: message`.
pub fn parse_ledger(text: &str) -> Result<Ledger, Vec<String>> {
    let mut claims: Vec<Claim> = Vec::new();
    let mut problems = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line_no = n + 1;
        let line = raw.trim();
        if let Some(head) = line.strip_prefix("## ") {
            if !head.starts_with("CLAIM-") {
                continue;
            }
            let (id, title) = head.split_once(':').unwrap_or((head, ""));
            let id = id.trim();
            if !is_claim_id(id) {
                problems.push(format!("{LEDGER_PATH}:{line_no}: `{id}` is not a claim ID"));
            }
            if claims.iter().any(|c| c.id == id) {
                problems.push(format!("{LEDGER_PATH}:{line_no}: `{id}` appears twice"));
            }
            claims.push(Claim {
                id: id.to_owned(),
                title: title.trim().to_owned(),
                status: Status::Planned,
                launch: false,
                proof: Proof::Unit,
                docs: Vec::new(),
                tests: Vec::new(),
                line: line_no,
            });
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some(claim) = claims.last_mut() else {
            continue;
        };
        let Some(field) = line.strip_prefix("- ") else {
            continue;
        };
        let Some((key, value)) = field.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let at = format!("{LEDGER_PATH}:{line_no}");
        match key {
            "status" => match Status::parse(value) {
                Some(s) => claim.status = s,
                None => problems.push(format!("{at}: unknown status `{value}`")),
            },
            "launch" => match value {
                "required" => claim.launch = true,
                "not required" => claim.launch = false,
                _ => problems.push(format!(
                    "{at}: launch must be `required` or `not required`, not `{value}`"
                )),
            },
            "proof" => match Proof::parse(value) {
                Some(p) => claim.proof = p,
                None => problems.push(format!("{at}: unknown proof `{value}`")),
            },
            "doc" => {
                let Some((path, rest)) = value.split_once('|') else {
                    problems.push(format!("{at}: doc must be `path | \"anchor\"`"));
                    continue;
                };
                match quoted(rest) {
                    Ok(q) if q.len() == 1 || q.len() == 2 => claim.docs.push(DocRef {
                        path: path.trim().to_owned(),
                        anchor: q[0].clone(),
                        phrase: q.get(1).cloned(),
                    }),
                    Ok(_) => problems.push(format!(
                        "{at}: doc takes an anchor and at most one status phrase"
                    )),
                    Err(e) => problems.push(format!("{at}: {e}")),
                }
            }
            "test" => match value.trim_matches('`').rsplit_once("::") {
                Some((path, function)) if path.ends_with(".rs") && !function.is_empty() => {
                    claim.tests.push(TestRef {
                        path: path.to_owned(),
                        function: function.to_owned(),
                    })
                }
                _ => problems.push(format!("{at}: test must be `path/to/file.rs::function`")),
            },
            "note" => {}
            _ => problems.push(format!("{at}: unknown field `{key}`")),
        }
    }
    if problems.is_empty() {
        Ok(Ledger { claims })
    } else {
        Err(problems)
    }
}

/// Lower-cases `s` and drops Markdown emphasis and code marks, so wording matches however it is
/// styled.
fn plain(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '*' && *c != '`')
        .collect::<String>()
        .to_lowercase()
}

/// Whether `phrase` occurs in `text` as whole words.
fn has_words(text: &str, phrase: &str) -> bool {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(i) = text[from..].find(phrase) {
        let start = from + i;
        let end = start + phrase.len();
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn is_list_item(line: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with("- ") || t.starts_with("* ") {
        return true;
    }
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0 && t[digits..].starts_with(". ")
}

/// The paragraph, list item or table row of `lines` that contains line `at`.
fn block_around(lines: &[&str], at: usize) -> String {
    let line = lines[at];
    if line.trim_start().starts_with('|') {
        return line.to_owned();
    }
    let ends = |l: &str| {
        let t = l.trim();
        t.is_empty() || t.starts_with('#') || t.starts_with('|') || t.starts_with("```")
    };
    let mut start = at;
    while start > 0 && !is_list_item(lines[start]) && !ends(lines[start - 1]) {
        start -= 1;
    }
    let mut end = at + 1;
    while end < lines.len() && !ends(lines[end]) && !is_list_item(lines[end]) {
        end += 1;
    }
    lines[start..end].join("\n")
}

fn check_doc(root: &Path, claim: &Claim, doc: &DocRef, problems: &mut Vec<String>) {
    let who = format!("{} ({})", claim.id, doc.path);
    let Ok(text) = fs::read_to_string(root.join(&doc.path)) else {
        problems.push(format!("{who}: the document does not exist"));
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    let anchor = plain(&doc.anchor);
    let Some(at) = lines.iter().position(|l| plain(l).contains(&anchor)) else {
        problems.push(format!(
            "{who}: the document no longer says \"{}\"; update the ledger with the document",
            doc.anchor
        ));
        return;
    };
    let block = plain(&block_around(&lines, at));
    let here = format!("{who}:{}", at + 1);
    match &doc.phrase {
        Some(phrase) => {
            let phrase = plain(phrase);
            if !claim.status.vocabulary().contains(&phrase.as_str()) {
                problems.push(format!(
                    "{here}: \"{phrase}\" is not wording for a {} claim (use one of {:?})",
                    claim.status.as_str(),
                    claim.status.vocabulary()
                ));
            } else if !has_words(&block, &phrase) {
                problems.push(format!(
                    "{here}: the ledger says {} but the document does not say \"{phrase}\" there",
                    claim.status.as_str()
                ));
            }
        }
        None if claim.status == Status::Active => {
            for other in [Status::Planned, Status::Reserved, Status::Open] {
                for word in other.vocabulary() {
                    if has_words(&block, word) {
                        problems.push(format!(
                            "{here}: the ledger says active but the document says \"{word}\""
                        ));
                    }
                }
            }
        }
        None => {
            if !claim
                .status
                .vocabulary()
                .iter()
                .any(|w| has_words(&block, w))
            {
                problems.push(format!(
                    "{here}: the ledger says {} but the document does not say so (expected one of {:?})",
                    claim.status.as_str(),
                    claim.status.vocabulary()
                ));
            }
        }
    }
}

fn is_header_line(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("#[") || t.starts_with("//") || t.starts_with("#![")
}

/// The name of the function declared on `line`, if any.
fn fn_name(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let t = t.strip_prefix("pub ").unwrap_or(t);
    let t = t.strip_prefix("pub(crate) ").unwrap_or(t);
    let t = t.strip_prefix("async ").unwrap_or(t);
    let t = t.strip_prefix("fn ")?;
    let end = t.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    Some(&t[..end])
}

/// The attribute and comment lines directly above line `at`, joined.
fn header_above(lines: &[&str], at: usize) -> String {
    let mut start = at;
    while start > 0 && is_header_line(lines[start - 1]) {
        start -= 1;
    }
    lines[start..at].join("\n")
}

fn check_test(root: &Path, claim: &Claim, test: &TestRef, problems: &mut Vec<String>) {
    let who = format!("{} ({test})", claim.id);
    let Ok(text) = fs::read_to_string(root.join(&test.path)) else {
        problems.push(format!("{who}: the test file does not exist"));
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    let candidates: Vec<usize> = (0..lines.len())
        .filter(|&i| fn_name(lines[i]) == Some(test.function.as_str()))
        .collect();
    if candidates.is_empty() {
        problems.push(format!("{who}: no such function"));
        return;
    }
    let mut last_problem = String::new();
    for at in candidates {
        let header = header_above(&lines, at);
        let ignored = header.contains("#[ignore");
        let problem = if !header.lines().any(|l| l.trim() == "#[test]") {
            "is not a #[test]".to_owned()
        } else if !claim_ids_in(&header).iter().any(|(_, id)| *id == claim.id) {
            format!("does not name {} in the comment above it", claim.id)
        } else if claim.status == Status::Active && ignored {
            "is #[ignore]d, so it proves nothing".to_owned()
        } else if claim.status == Status::Open && !ignored {
            "must be #[ignore]d while the weakness is open (it is expected to fail)".to_owned()
        } else {
            return;
        };
        last_problem = problem;
    }
    problems.push(format!("{who}: {last_problem}"));
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

fn markdown_files(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .map(|e| e.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    out.retain(|p| p.extension().is_some_and(|e| e == "md"));
    out.sort();
    out
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Every test in the source tree that names claim IDs in the comment above it.
fn tagged_tests(root: &Path, problems: &mut Vec<String>, ledger: &Ledger) {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    for file in files {
        let rel = relative(root, &file);
        if rel.starts_with("crates/xcr-claims/") {
            continue; // its own fixtures use made-up IDs
        }
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        if !text.contains("CLAIM-") {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        for (line_no, id) in claim_ids_in(&text) {
            let Some(claim) = ledger.get(&id) else {
                problems.push(format!("{rel}:{line_no}: `{id}` is not in {LEDGER_PATH}"));
                continue;
            };
            // If the mention is in the header of a function, that function must be listed.
            let mut i = line_no - 1;
            if !is_header_line(lines[i]) {
                continue;
            }
            while i < lines.len() && is_header_line(lines[i]) {
                i += 1;
            }
            if let Some(name) = lines.get(i).and_then(|l| fn_name(l))
                && !claim
                    .tests
                    .iter()
                    .any(|t| t.path == rel && t.function == name)
            {
                problems.push(format!(
                    "{rel}:{line_no}: test `{name}` names {id} but is not listed under it in {LEDGER_PATH}"
                ));
            }
        }
    }
}

/// Runs every check against the repository at `root`. An empty list means the ledger holds.
pub fn check(root: &Path) -> Vec<String> {
    let text = match fs::read_to_string(root.join(LEDGER_PATH)) {
        Ok(t) => t,
        Err(e) => return vec![format!("{LEDGER_PATH}: {e}")],
    };
    let ledger = match parse_ledger(&text) {
        Ok(l) => l,
        Err(p) => return p,
    };
    check_ledger(root, &ledger)
}

/// Runs every check of an already parsed ledger against the repository at `root`.
pub fn check_ledger(root: &Path, ledger: &Ledger) -> Vec<String> {
    let mut problems = Vec::new();
    if ledger.claims.is_empty() {
        problems.push(format!("{LEDGER_PATH}: the ledger has no claims"));
    }
    for claim in &ledger.claims {
        let at = format!("{LEDGER_PATH}:{}: {}", claim.line, claim.id);
        if claim.title.is_empty() {
            problems.push(format!("{at}: the claim has no wording"));
        }
        if claim.docs.is_empty() {
            problems.push(format!("{at}: no document makes this claim"));
        }
        match claim.status {
            Status::Active | Status::Open => {
                if claim.tests.is_empty() {
                    problems.push(format!(
                        "{at}: an {} claim must name its tests",
                        claim.status.as_str()
                    ));
                } else if claim.status == Status::Active
                    && !claim
                        .tests
                        .iter()
                        .any(|t| claim.proof.satisfied_by(&t.path))
                {
                    problems.push(format!(
                        "{at}: needs a {} test (none of its tests is one)",
                        claim.proof.as_str()
                    ));
                }
            }
            Status::Planned | Status::Reserved => {
                if !claim.tests.is_empty() {
                    problems.push(format!(
                        "{at}: a {} claim names no tests; promote it to active in the commit that adds them",
                        claim.status.as_str()
                    ));
                }
            }
        }
        for doc in &claim.docs {
            check_doc(root, claim, doc, &mut problems);
        }
        for test in &claim.tests {
            check_test(root, claim, test, &mut problems);
        }
    }
    tagged_tests(root, &mut problems, ledger);
    for doc in markdown_files(&root.join("docs")) {
        let rel = relative(root, &doc);
        let Ok(text) = fs::read_to_string(&doc) else {
            continue;
        };
        for (line_no, id) in claim_ids_in(&text) {
            if rel != LEDGER_PATH && ledger.get(&id).is_none() {
                problems.push(format!("{rel}:{line_no}: `{id}` is not in {LEDGER_PATH}"));
            }
        }
    }
    problems
}

/// The launch-readiness report (`docs/TESTING.md`, launch readiness) as Markdown.
pub fn readiness_report(ledger: &Ledger) -> String {
    let count = |s: Status| ledger.claims.iter().filter(|c| c.status == s).count();
    let blockers: Vec<&Claim> = ledger
        .claims
        .iter()
        .filter(|c| c.launch && c.status != Status::Active)
        .collect();
    let mut out = String::new();
    out.push_str("# Credits launch-readiness report\n\n");
    out.push_str(&format!(
        "{} claims: {} active, {} planned, {} reserved, {} open weaknesses.\n\n",
        ledger.claims.len(),
        count(Status::Active),
        count(Status::Planned),
        count(Status::Reserved),
        count(Status::Open)
    ));
    if blockers.is_empty() {
        out.push_str("**Ready:** every claim required for launch is active and proven.\n\n");
    } else {
        out.push_str(&format!(
            "**Not ready:** {} claims required for launch are not active yet.\n\n",
            blockers.len()
        ));
        out.push_str("| Claim | Status | What it promises |\n| :--- | :--- | :--- |\n");
        for c in &blockers {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                c.id,
                c.status.as_str(),
                c.title
            ));
        }
        out.push('\n');
    }
    out.push_str("## Every claim\n\n| Claim | Status | Launch | Proof | Tests | What it promises |\n| :--- | :--- | :---: | :--- | ---: | :--- |\n");
    for c in &ledger.claims {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            c.id,
            c.status.as_str(),
            if c.launch { "yes" } else { "" },
            c.proof.as_str(),
            c.tests.len(),
            c.title
        ));
    }
    out
}

/// Claims required for launch that are not active.
pub fn launch_blockers(ledger: &Ledger) -> Vec<&Claim> {
    ledger
        .claims
        .iter()
        .filter(|c| c.launch && c.status != Status::Active)
        .collect()
}

mod release_probe;
pub use release_probe::release_probe;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_ids_are_recognised() {
        assert!(is_claim_id("CLAIM-PRIV-01"));
        assert!(is_claim_id("CLAIM-SAFE-09b"));
        assert!(!is_claim_id("CLAIM-priv-01"));
        assert!(!is_claim_id("CLAIM-PRIV-1"));
        assert!(!is_claim_id("CLAIM-PRIV"));
        assert_eq!(
            claim_ids_in("a CLAIM-A-01, and CLAIM-B-02.\nCLAIM-C-03"),
            vec![
                (1, "CLAIM-A-01".to_owned()),
                (1, "CLAIM-B-02".to_owned()),
                (2, "CLAIM-C-03".to_owned())
            ]
        );
    }

    #[test]
    fn whole_words_only() {
        assert!(has_words("partly active: x", "active"));
        assert!(!has_words("inactive", "active"));
        assert!(!has_words("activated", "active"));
        assert!(has_words("library only", "library only"));
    }

    #[test]
    fn blocks_are_paragraphs_items_and_rows() {
        let lines = [
            "Intro",
            "line two",
            "",
            "- item one",
            "  continues",
            "- item two",
            "| a | b |",
        ];
        assert_eq!(block_around(&lines, 1), "Intro\nline two");
        assert_eq!(block_around(&lines, 4), "- item one\n  continues");
        assert_eq!(block_around(&lines, 5), "- item two");
        assert_eq!(block_around(&lines, 6), "| a | b |");
    }
}
