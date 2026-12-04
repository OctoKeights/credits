// SPDX-License-Identifier: Apache-2.0

//! Layer 1 of `docs/TESTING.md`: the claims ledger must hold on every push. Each problem names
//! the ledger entry, document or test to fix.

use std::path::Path;

#[test]
fn the_claims_ledger_holds() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let problems = xcr_claims::check(&root);
    assert!(
        problems.is_empty(),
        "{} problems in the claims ledger:\n{}",
        problems.len(),
        problems.join("\n")
    );
}
