---

## 2. Improved `CONTRIBUTING.md`

```markdown
<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Contributing to Credits

Thank you for contributing to Credits (`XCR`). Code reviews, bug reports, benchmark results, and pull requests are all welcome.

> **Reporting Security Issues:** Never disclose potential vulnerabilities in public issues, discussions, or pull requests. Report them privately via [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new) (see [docs/SECURITY.md §5](docs/SECURITY.md) and [docs/GOVERNANCE.md §9](docs/GOVERNANCE.md)).

---

## 1. Change & Review Workflow

The complete governance rules live in [docs/GOVERNANCE.md](docs/GOVERNANCE.md). In summary:

1. **Consensus Changes Require a Proposal First:** Any change affecting deterministic node computation, wire/record schemas, protocol parameters, or release verification rules requires an accepted proposal in [`docs/proposals/`](docs/proposals/README.md) before implementation is merged. Changes confined to client apps, websites, `xcr-gateway`, or non-consensus node internals do not.
2. **Fork, Branch, and Sign Every Commit:** Work in a personal fork and target `main`. Every commit must be cryptographically signed (`git config commit.gpgsign true` using a GPG or SSH key registered on GitHub). Pull requests use rebase or squash workflows—no merge commits.
3. **Review Gates:** All PRs require passing CI and **two maintainer approvals**. Changes touching Layer 1 (Rules), golden test vectors (`crates/*/tests/vectors/`), state root computation, or epoch sealing additionally require approval from a designated consensus reviewer ([`.github/CODEOWNERS`](.github/CODEOWNERS)). *(Note: Until branch protection rules are formally locked on GitHub, maintainers enforce these gates manually.)*
4. **Release Branches:** Releases are cut from `release/X.Y` branches and validated on `xcr-testnet-beta-2027` prior to final tagging. Bug fixes land on `main` first and are cherry-picked onto the active release branch.

### Commits Assisted by AI Agents

When maintainers or contributors use an AI coding agent (such as Claude), the human responsible for the change must remain the Git **author**, while the agent is credited via a `Co-Authored-By:` commit trailer.

Configure the agent's working clone once so commits carry your authorship while preserving the agent's committer signing key:

```sh
git config author.name  "Your Name"
git config author.email "<id>+<login>@users.noreply.github.com"