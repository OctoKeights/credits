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

//! The ledger check catches each kind of mismatch `docs/TESTING.md` §1 lists. Each test builds a
//! small repository in a temporary folder and checks one case.

use std::fs;
use std::path::PathBuf;

struct Repo(PathBuf);

impl Repo {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr-claims-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("docs")).unwrap();
        Repo(dir)
    }

    fn file(&self, path: &str, text: &str) -> &Self {
        let p = self.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
        self
    }

    fn problems(&self) -> Vec<String> {
        xcr_claims::check(&self.0)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const DOC: &str = "# Guide\n\n| # | Safeguard | Status |\n| --- | --- | --- |\n| 1 | Fees go to the pool below the floor | **Library only** |\n| 2 | Hedged signatures | **Active** |\n";

const TEST_OK: &str = "/// Proves CLAIM-SAFE-02.\n#[test]\nfn hedged() {}\n";

fn ledger(extra: &str) -> String {
    format!(
        "# Claims\n\n## CLAIM-SAFE-01: Fees go to the pool below the floor\n- status: planned\n- launch: required\n- doc: docs/GUIDE.md | \"Fees go to the pool\"\n\n## CLAIM-SAFE-02: Hedged signatures\n- status: active\n- launch: required\n- doc: docs/GUIDE.md | \"Hedged signatures\"\n- test: crates/a/src/lib.rs::hedged\n{extra}"
    )
}

fn base(tag: &str) -> Repo {
    let r = Repo::new(tag);
    r.file("docs/GUIDE.md", DOC)
        .file("crates/a/src/lib.rs", TEST_OK)
        .file("docs/CLAIMS.md", &ledger(""));
    r
}

fn assert_one(problems: &[String], needle: &str) {
    assert!(
        problems.iter().any(|p| p.contains(needle)),
        "expected a problem containing {needle:?}, got {problems:#?}"
    );
}

#[test]
fn a_consistent_ledger_passes() {
    assert_eq!(base("ok").problems(), Vec::<String>::new());
}

#[test]
fn an_active_claim_without_tests_fails() {
    let r = base("no-tests");
    r.file(
        "docs/CLAIMS.md",
        &ledger("").replace("- test: crates/a/src/lib.rs::hedged\n", ""),
    );
    assert_one(&r.problems(), "must name its tests");
}

#[test]
fn a_missing_or_ignored_or_untagged_test_fails() {
    let r = base("bad-test");
    r.file("crates/a/src/lib.rs", "#[test]\nfn other() {}\n");
    assert_one(&r.problems(), "no such function");
    r.file(
        "crates/a/src/lib.rs",
        "/// CLAIM-SAFE-02\n#[test]\n#[ignore]\nfn hedged() {}\n",
    );
    assert_one(&r.problems(), "#[ignore]d");
    r.file("crates/a/src/lib.rs", "#[test]\nfn hedged() {}\n");
    assert_one(&r.problems(), "does not name CLAIM-SAFE-02");
    r.file("crates/a/src/lib.rs", "/// CLAIM-SAFE-02\nfn hedged() {}\n");
    assert_one(&r.problems(), "is not a #[test]");
}

#[test]
fn a_test_naming_an_unknown_claim_fails() {
    let r = base("unknown");
    r.file(
        "crates/a/src/lib.rs",
        &format!("{TEST_OK}/// Proves CLAIM-SAFE-99.\n#[test]\nfn stray() {{}}\n"),
    );
    assert_one(&r.problems(), "`CLAIM-SAFE-99` is not in docs/CLAIMS.md");
}

#[test]
fn a_tagged_test_must_be_listed() {
    let r = base("unlisted");
    r.file(
        "crates/a/src/lib.rs",
        &format!("{TEST_OK}/// Also CLAIM-SAFE-02.\n#[test]\nfn extra() {{}}\n"),
    );
    assert_one(
        &r.problems(),
        "test `extra` names CLAIM-SAFE-02 but is not listed",
    );
}

#[test]
fn document_wording_must_match_the_status() {
    // The ledger promotes claim 1 without the document changing.
    let r = base("promote");
    r.file(
        "docs/CLAIMS.md",
        &ledger("").replacen("- status: planned", "- status: active", 1).replacen(
            "- doc: docs/GUIDE.md | \"Fees go to the pool\"\n",
            "- doc: docs/GUIDE.md | \"Fees go to the pool\"\n- test: crates/a/src/lib.rs::hedged\n",
            1,
        ),
    );
    assert_one(
        &r.problems(),
        "the ledger says active but the document says \"library only\"",
    );

    // The document says a planned claim is active.
    let r = base("doc-overstates");
    r.file(
        "docs/GUIDE.md",
        &DOC.replace("**Library only**", "**Active**"),
    );
    assert_one(
        &r.problems(),
        "the ledger says planned but the document does not say so",
    );

    // The document stops making the claim.
    let r = base("doc-gone");
    r.file(
        "docs/GUIDE.md",
        &DOC.replace("Hedged signatures", "Something else"),
    );
    assert_one(&r.problems(), "the document no longer says");
}

#[test]
fn an_explicit_phrase_must_fit_the_status_and_appear() {
    let r = base("phrase");
    r.file(
        "docs/CLAIMS.md",
        &ledger("").replace(
            "\"Fees go to the pool\"",
            "\"Fees go to the pool\" | \"active\"",
        ),
    );
    assert_one(&r.problems(), "is not wording for a planned claim");
    r.file(
        "docs/CLAIMS.md",
        &ledger("").replace(
            "\"Fees go to the pool\"",
            "\"Fees go to the pool\" | \"reserved\"",
        ),
    );
    assert_one(&r.problems(), "is not wording for a planned claim");
}

#[test]
fn planned_claims_name_no_tests() {
    let r = base("planned-tests");
    r.file(
        "docs/CLAIMS.md",
        &ledger("").replacen(
            "- doc: docs/GUIDE.md | \"Fees go to the pool\"\n",
            "- doc: docs/GUIDE.md | \"Fees go to the pool\"\n- test: crates/a/src/lib.rs::hedged\n",
            1,
        ),
    );
    assert_one(&r.problems(), "a planned claim names no tests");
}

#[test]
fn the_required_proof_layer_is_enforced() {
    let r = base("layer");
    r.file(
        "docs/CLAIMS.md",
        &ledger("").replace("- test: crates/a", "- proof: wiring\n- test: crates/a"),
    );
    assert_one(&r.problems(), "needs a wiring test");
    r.file("crates/a/src/lib.rs", "")
        .file("crates/xcr-node/src/lib.rs", TEST_OK)
        .file(
            "docs/CLAIMS.md",
            &ledger("").replace(
                "- test: crates/a/src/lib.rs::hedged",
                "- proof: wiring\n- test: crates/xcr-node/src/lib.rs::hedged",
            ),
        );
    assert_eq!(r.problems(), Vec::<String>::new());
}

#[test]
fn open_weaknesses_keep_an_ignored_attack_test() {
    let r = base("open");
    r.file(
        "docs/GUIDE.md",
        &format!("{DOC}\nA known weakness: a spoofed handshake is expensive.\n"),
    )
    .file(
        "docs/CLAIMS.md",
        &ledger("\n## CLAIM-ATK-01: Spoofed handshakes are cheap to refuse\n- status: open\n- doc: docs/GUIDE.md | \"spoofed handshake\"\n- test: crates/a/tests/attack.rs::spoof\n"),
    )
    .file("crates/a/tests/attack.rs", "/// CLAIM-ATK-01\n#[test]\nfn spoof() {}\n");
    assert_one(
        &r.problems(),
        "must be #[ignore]d while the weakness is open",
    );
    r.file(
        "crates/a/tests/attack.rs",
        "/// CLAIM-ATK-01\n#[test]\n#[ignore = \"open weakness\"]\nfn spoof() {}\n",
    );
    assert_eq!(r.problems(), Vec::<String>::new());
}

#[test]
fn documents_may_only_cite_known_claims() {
    let r = base("doc-cite");
    r.file("docs/OTHER.md", "See CLAIM-SAFE-77.\n");
    assert_one(
        &r.problems(),
        "docs/OTHER.md:1: `CLAIM-SAFE-77` is not in docs/CLAIMS.md",
    );
}

#[test]
fn the_report_lists_launch_blockers() {
    let ledger = xcr_claims::parse_ledger(&ledger("")).unwrap();
    let report = xcr_claims::readiness_report(&ledger);
    assert!(report.contains("**Not ready:** 1 claims"));
    assert!(report.contains("| CLAIM-SAFE-01 | planned |"));
    assert_eq!(xcr_claims::launch_blockers(&ledger).len(), 1);
}
