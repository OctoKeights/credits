<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Contributing

Code reviews, security reports, bug reports and benchmark results are all welcome through
GitHub issues and pull requests. Please report security issues privately (see
[docs/SECURITY.md](docs/SECURITY.md)).

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree that your contribution is licensed
under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`) in accordance with Section 5 of
that licence, without additional terms (see [LICENSING.md](LICENSING.md)).

## Before you open a pull request

```sh
# 1. Confirm zero third-party crates in Cargo.lock (must return empty)
rg "source =" Cargo.lock

# 2. Formatting, strict Clippy across all targets, and full test suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

For multi-repository changes across `xcr-core`, `xcr-gateway`, `xcr-ui`, `xcr-desktop`, `xcr-ios`,
`xcr-android` and `xcr-web` — including tag ordering (`core-X.Y.Z` -> `ui-X.Y.Z`), preserving
bundled `assets/licences.txt` notices via `cargo fetch`, and regenerating `xcr-web` reference docs
(`scripts/dev-site.rs` and `web/org/tools/build.rs`) — see
[docs/RELEASE_AND_OPERATIONS.md](docs/RELEASE_AND_OPERATIONS.md).
