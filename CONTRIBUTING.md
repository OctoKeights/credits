<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Contributing

Thank you for your interest in Credits. Code reviews, security reports, bug reports and benchmark
results are all welcome through GitHub issues and pull requests. Please report security issues
privately (see [docs/SECURITY.md](docs/SECURITY.md)).

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree that your contribution is licensed
under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`) in accordance with Section 5 of
that licence, without additional terms (see [LICENSING.md](LICENSING.md)).

## Before you open a pull request

Run the same checks that continuous integration runs, with a stable Rust toolchain (1.88 or later):

```sh
# 1. Confirm that Cargo.lock lists no third-party crates (this must print nothing)
grep "source =" Cargo.lock

# 2. Check formatting, run Clippy on all targets with warnings as errors, and run the full test suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

A new crate must be given a layer (rules, node or client) in `crates/xcr-contracts/tests/layers.rs`;
the test suite fails until it is. A change that alters a message or record format that nodes
already exchange or store needs network coordination; see
[docs/UPGRADES.md](docs/UPGRADES.md), section 10.

Some changes span several repositories (`xcr-core`, `xcr-gateway`, `xcr-ui`, `xcr-desktop`,
`xcr-ios`, `xcr-android` and `xcr-web`). For the tag order (`core-X.Y.Z`, then `ui-X.Y.Z`), keeping
the bundled `assets/licences.txt` notices current with `cargo fetch`, and regenerating the
`xcr-web` reference documents (`scripts/dev-site.rs` and `web/org/tools/build.rs`), see
[docs/RELEASE_AND_OPERATIONS.md](docs/RELEASE_AND_OPERATIONS.md).
