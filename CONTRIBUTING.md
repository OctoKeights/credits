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
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`cargo test` includes the licensing checks. If they fail because dependencies changed, run
the command they print to regenerate the lists, and commit the result.
