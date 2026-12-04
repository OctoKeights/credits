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

//! The inventory of `docs/KEY_ROTATION_PLAN.md` §2, kept by a scan of the node's own sources: no
//! handler decides who may act for an account by hashing a key and comparing it with the
//! account's address, or through a stateless helper that does, outside the exceptions listed
//! here with their reasons. Each exception must still be found, so the list cannot rot.

use std::fs;
use std::path::{Path, PathBuf};

/// The crates whose sources run on a node and touch accounts.
const SCANNED: &[&str] = &[
    "xcr-ops/src",
    "xcr-node/src",
    "xcr-state/src",
    "xcr-storage/src",
];

/// The stateless forms that hash a key and compare it with an account (each has a ledger-aware
/// `_in` twin in `xcr-contracts`). Wallets keep using these; a node must not.
const STATELESS_CALLS: &[&str] = &[
    "verify_pocket_sig(",
    "verify_bundle_or_lane_sig(",
    "verify_gift_or_burn_sig(",
    "verify_gov_or_shield_sig(",
    "verify_free_transfer_sig(",
    "verify_deed_or_endorsement_sig(",
    "verify_handle_sig(",
    "verify_price_sig(",
    "verify_pool_sig(",
    "verify_owner_or_guardian_sig(",
    "verify_allowance_open(",
    "verify_guardian_registration_sig(",
    "verify_limited_key_adjust_sig(",
    "verify_trade_key_bind(",
    "check_metered_cash(",
    "check_metered_cancel(",
    "DigitalCheck::from_bytes(",
    "MeteredCheck::from_bytes(",
    "LimitedKeyGrant::from_bytes(",
    "AtomicSwapOffer::from_bytes(",
    ".verify_grant(",
    ".verify_signature(",
];

/// Where a key may still be hashed or checked statelessly, and why that is not "may this key act
/// for this account": `(file under crates/, the whole line, trimmed, reason)`.
const EXCEPTIONS: &[(&str, &str, &str)] = &[
    (
        "xcr-ops/src/cancel_copilot.rs",
        "let cancel_id = copilot_cancel_digest(chain, send_id, sender, &copilot_pubkey.to_address());",
        "the co-pilot is a delegated key, registered and checked as a key, not as an account",
    ),
    (
        "xcr-ops/src/restricted_keys.rs",
        "proxy_pubkey.to_address().short_hex(),",
        "names a delegated key in a message",
    ),
    (
        "xcr-ops/src/restricted_keys.rs",
        "proxy_pubkey.to_address().short_hex()",
        "names a delegated key in a message",
    ),
    (
        "xcr-ops/src/restricted_keys.rs",
        "let delegate = actor_pubkey.to_address();",
        "looks up a delegated key, which is stored under its own hash",
    ),
    (
        "xcr-state/src/ledger_apply.rs",
        "let del = pk.to_address();",
        "stores a delegated key under its own hash",
    ),
    (
        "xcr-state/src/trade_keys.rs",
        "let delegate = pk.to_address();",
        "looks up a delegated trade key under its own hash",
    ),
    (
        "xcr-state/src/archival.rs",
        "if record.is_none() && leaf.public_key.to_address() != leaf.address {",
        "revival checks a never-rotated leaf; a rotated one is checked against its key record",
    ),
    (
        "xcr-node/src/mesh_node/seal_apply.rs",
        "let rew_addr = rew_pk.to_address();",
        "a reward address is the hash of the reward key; the credit keeps a key record's key",
    ),
    (
        "xcr-node/src/mesh_node/payment_handlers.rs",
        "if self.wan_sync.peer.is_none() && author_pubkey.to_address() == share.author {",
        "a share's author is a node identity, not an account",
    ),
    (
        "xcr-node/src/mesh_node/payment_handlers.rs",
        "let addr = pk.to_address();",
        "a validator's key bundle names its node identity",
    ),
    (
        "xcr-node/src/mesh_node/seal_chain_store.rs",
        ".to_address()",
        "a validator's key bundle names its node identity (`bundle_address`)",
    ),
    (
        "xcr-node/src/mesh_node/startup.rs",
        ".to_address();",
        "a validator's key bundle names its node identity",
    ),
    (
        "xcr-node/src/mesh_node/seal_agreement/messages.rs",
        "|| !proposal.verify_signature(&chain, state.engine.committee())",
        "a seal proposal's committee signature, not an account's",
    ),
    (
        "xcr-ops/src/limited_keys.rs",
        "|| !actor_pubkey.verify(expected_spend.as_bytes(), &actor_sig)",
        "a limited key's spend: the session key is delegated and compared with the grant",
    ),
];

fn is_test_source(rel: &str) -> bool {
    rel.split('/').any(|part| {
        let stem = part.strip_suffix(".rs").unwrap_or(part);
        stem == "tests"
            || stem.ends_with("_tests")
            || stem.starts_with("test_")
            || stem.ends_with("_test_kit")
            || stem == "wire_test_kit"
    })
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The non-test lines of every scanned source: `(file under crates/, line number, line)`. An
/// inline `#[cfg(test)] mod … {` block runs to the end of its file and is left out.
fn node_source_lines() -> Vec<(String, usize, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut lines = Vec::new();
    for root in SCANNED {
        let mut files = Vec::new();
        rust_files(&crates.join(root), &mut files);
        files.sort();
        for path in files {
            let rel = path
                .strip_prefix(crates)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_source(&rel) {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            let all: Vec<&str> = text.lines().collect();
            for (i, line) in all.iter().enumerate() {
                if line.trim() == "#[cfg(test)]"
                    && all.get(i + 1).is_some_and(|next| {
                        let next = next.trim();
                        next.starts_with("mod ") && next.ends_with('{')
                    })
                {
                    break;
                }
                lines.push((rel.clone(), i + 1, (*line).to_owned()));
            }
        }
    }
    lines
}

/// What is wrong with one non-test source line: `may_act_near` says whether `may_act(` is within
/// three lines of it. An exception that excuses the line is marked in `used`.
fn problems_on(file: &str, line: &str, may_act_near: bool, used: &mut [bool]) -> Vec<String> {
    let code = line.trim();
    if code.starts_with("//") {
        return Vec::new();
    }
    let excused = EXCEPTIONS
        .iter()
        .position(|(f, whole, _)| *f == file && code == *whole);
    if let Some(i) = excused {
        used[i] = true;
        return Vec::new();
    }
    let mut problems = Vec::new();
    if code.contains("to_address()") {
        problems.push("hashes a key to an address".to_owned());
    }
    for call in STATELESS_CALLS {
        let found = code.match_indices(call).any(|(pos, _)| {
            call.starts_with('.')
                || call.contains("::")
                || !code[..pos]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
        });
        if found {
            problems.push(format!("calls the stateless `{call}`"));
        }
    }
    // A handler that checks a raw signature by an actor's key asks `may_act` right next to it.
    if file.starts_with("xcr-ops/")
        && (code.contains("pubkey.verify(") || code.contains("sp_pk.verify("))
        && !may_act_near
    {
        problems
            .push("checks an actor's signature without asking the ledger who may act".to_owned());
    }
    problems
}

/// Proves CLAIM-SAFE-04b: every handler that decides whether a key may act for an account asks
/// the ledger (`may_act`, `verify_account_sig_in` or an `_in` twin), so a rotated account's old
/// key acts nowhere. The only keys still matched by their hash are new accounts (an address is
/// born from its first key), delegated keys and node identities, each listed with its reason.
#[test]
fn no_node_handler_matches_an_account_to_a_key_by_hashing_the_key() {
    let lines = node_source_lines();
    assert!(lines.len() > 20_000, "the scan found the sources");
    let mut used = vec![false; EXCEPTIONS.len()];
    let mut problems = Vec::new();
    for (i, (file, no, line)) in lines.iter().enumerate() {
        let near = lines[i.saturating_sub(3)..(i + 4).min(lines.len())]
            .iter()
            .any(|(f, _, l)| f == file && l.contains("may_act("));
        for problem in problems_on(file, line, near, &mut used) {
            problems.push(format!(
                "crates/{file}:{no}: {}\n    {problem}",
                line.trim()
            ));
        }
    }
    for (i, (file, whole, why)) in EXCEPTIONS.iter().enumerate() {
        assert!(!why.is_empty());
        if !used[i] {
            problems.push(format!(
                "the exception `{whole}` in crates/{file} matches nothing: remove it"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "{} places decide who may act for an account without the ledger \
         (docs/KEY_ROTATION_PLAN.md section 2):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// The scan catches what it is for: a handler that hashes a key, calls a stateless helper, or
/// checks a raw signature with no `may_act` near it; and it skips test sources only.
#[test]
fn the_inventory_scan_catches_a_hashed_key_comparison() {
    let mut used = vec![false; EXCEPTIONS.len()];
    let htlc = "xcr-ops/src/htlc.rs";
    let hashed = "    if sender_pubkey.to_address() != *sender {";
    assert_eq!(problems_on(htlc, hashed, true, &mut used).len(), 1);
    let stateless = "    if !verify_pocket_sig(&d.public_key, &d.from, &id, &d.signature) {";
    assert_eq!(problems_on(htlc, stateless, true, &mut used).len(), 1);
    let twin = "    if !verify_pocket_sig_in(state, &d.public_key, &d.from, &id, &d.signature) {";
    assert!(problems_on(htlc, twin, true, &mut used).is_empty());
    let raw = "        .is_some_and(|s| sender_pubkey.verify(expected_id.as_bytes(), &s));";
    assert_eq!(problems_on(htlc, raw, false, &mut used).len(), 1);
    assert!(problems_on(htlc, raw, true, &mut used).is_empty());
    // An exception excuses its own line in its own file only.
    let delegate = "let delegate = actor_pubkey.to_address();";
    assert!(problems_on("xcr-ops/src/restricted_keys.rs", delegate, false, &mut used).is_empty());
    assert_eq!(problems_on(htlc, delegate, false, &mut used).len(), 1);
    assert!(is_test_source("xcr-node/src/key_rotation_tests.rs"));
    assert!(is_test_source("xcr-node/src/mesh_node/tests/seal.rs"));
    assert!(!is_test_source("xcr-ops/src/htlc.rs"));
}
