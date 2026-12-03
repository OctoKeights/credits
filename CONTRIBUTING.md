# Contributing

Code reviews, security reports, bug reports and benchmark results are all welcome through
GitHub issues and pull requests. Please report security issues privately (see
[docs/SECURITY.md](docs/SECURITY.md)).

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree to the contribution terms in
[LICENSING.md](LICENSING.md#contributions). In short, your contribution is licensed under
`AGPL-3.0-or-later`. Both exceptions also apply to it, wherever it ends up: official app-store
builds under Apache-2.0, and the integration exception for the SDK crates.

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
