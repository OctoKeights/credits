<!-- Thank you for contributing. See CONTRIBUTING.md and docs/GOVERNANCE.md.
     Security issues: do not open a pull request. Report them privately:
     https://github.com/xcr-org/xcr-core/security/advisories/new -->

## What this changes and why

<!-- A few sentences. Link the issue or improvement proposal (docs/proposals/). -->

## Tier

<!-- docs/UPGRADES.md §10. Pick one. -->

- [ ] Tier 2: node, CLI, SDK or wallet change outside consensus; patched and unpatched nodes compute the same state
- [ ] Tier 3: changes what nodes compute or a format they exchange or store. Proposal: XIP-____

## Checklist

- [ ] Every commit is signed
- [ ] `grep "source =" Cargo.lock` prints nothing (no third-party crates)
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` pass
- [ ] No file under `crates/*/tests/vectors/` changed, or every changed line is explained above (a changed line is always Tier 3)
- [ ] A rule change is a new `RuleSchedule` entry, not an edit to an existing rule
- [ ] Documents updated in the same change, and `docs/CLAIMS.md` if a claim's wording or status changed
- [ ] Changes needed in other repositories (`xcr-gateway`, `xcr-ui`, `xcr-desktop`, `xcr-ios`, `xcr-android`, `xcr-web`) are listed below

## Other repositories affected

<!-- For example: "xcr-web: rebuild the developer reference (new CLI flag)". Write "None" if none. -->
