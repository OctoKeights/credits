<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Contributing

Thank you for your interest in Credits. Code reviews, security reports, bug reports and benchmark
results are all welcome through GitHub issues and pull requests. Please report security issues
privately through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new),
never in a public issue or pull request (see [docs/SECURITY.md](docs/SECURITY.md) §5 and
[docs/GOVERNANCE.md](docs/GOVERNANCE.md) §9).

## How changes are made

[docs/GOVERNANCE.md](docs/GOVERNANCE.md) is the full process. In short:

- **Consensus changes start as a proposal.** Anything that changes what nodes compute, a message
  or record format, a parameter or the release rule needs an improvement proposal in
  [docs/proposals/](docs/proposals/README.md) before code is merged. Apps, websites, the gateway
  and node changes outside consensus don't.
- **Work in a fork and open a pull request against `main`.** Sign every commit
  (`git config commit.gpgsign true`, with a GPG or SSH signing key added to your GitHub
  account). Pull requests are rebased or squashed; there are no merge commits.
- **Review.** A pull request needs green CI and two maintainer approvals. Changes to the rules
  layer, the vector files under `crates/*/tests/vectors/`, the state root or how a node applies
  a seal also need a consensus reviewer ([.github/CODEOWNERS](.github/CODEOWNERS)). These rules
  are written down but not enforced on GitHub yet.
- **Releases** are cut on `release/X.Y` branches and tried on the practice network before they
  ship. Fixes land on `main` first and are copied to the release branch. When changing the
  workspace package version, update the version requirements on local path dependencies too.

## Commits made with an AI agent

Some maintainer work is done with Claude or another AI agent. Those commits name the maintainer
who asked for the work as the author and credit the agent with a `Co-Authored-By:` trailer, so
the history shows who is responsible for each change. Set it once in the clone the agent works in:

```sh
git config author.name  "Your Name"
git config author.email "<id>+<login>@users.noreply.github.com"   # your GitHub noreply address
```

The committer stays the agent's own identity, so its signing key still verifies the commit. The
`Commit authors` CI job fails if a commit is authored by an agent identity.

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree that your contribution is licensed
under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`) in accordance with Section 5 of
that licence, without additional terms (see [LICENSING.md](LICENSING.md)).

## File header

Every source file starts with the Credits banner: 33 lines, 100 columns wide, which carries the
`Apache-2.0` licence identifier and the copyright line. Copy it unchanged from any existing file,
followed by one blank line. Rust, JavaScript and Solidity files use it as it is (`//` at each end
of a line); CSS files use `/*` and `*/` in their place, and shell, Python, Perl and PowerShell
scripts use `##`, so the art keeps its alignment. A script's `#!` line stays first, above the
banner. Solidity files are the one exception: solc reads every `SPDX-License-Identifier:` in a
file and refuses to compile one that has two, or one whose value is not a licence name, so in a
`.sol` file the banner's identifier line drops its colon (a space keeps the width) and a one-line
`// SPDX-License-Identifier: Apache-2.0` follows the banner.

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
