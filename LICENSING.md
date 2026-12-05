---

## 3. Improved `LICENSING.md`

```markdown
<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Licensing

All original source code and documentation in this repository is free and open-source software licensed under the **[Apache License, Version 2.0](LICENSE)** (`Apache-2.0`).

---

## Summary of Terms

* **Broad Copyright & Patent Grants (Sections 2 & 3):** Individuals, wallet developers, merchants, exchanges, custodians, payment processors, hardware-signer manufacturers, and app-store publishers may freely use, copy, modify, integrate, and distribute this software in source or binary form under `Apache-2.0`—without copyleft obligations. This includes an explicit, royalty-free patent grant (which terminates defensively if a user initiates patent litigation alleging that the work infringes a patent).
* **Inbound Contributions (Section 5):** Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in this repository is licensed under `Apache-2.0` without additional terms or a separate Contributor Licence Agreement (CLA). Only submit code that you authored or that carries a licence compatible with `Apache-2.0` redistribution.
* **Trademarks Excluded (Section 6):** `Apache-2.0` grants no rights to use project trademarks, tickers, logos, or brand identifiers. Use of the **Credits** and **XCR** names and the `∀` crest is governed by [TRADEMARK.md](TRADEMARK.md).

---

## Zero-Dependency Scope & Third-Party Notices

* **Core Protocol (`xcr-core`):** All 27 workspace crates compile with **zero external Rust dependencies** (`Cargo.lock` contains exclusively workspace crates).
* **Reference Test Vectors:** Cryptographic test vectors and reference files adapted from external specifications retain their original upstream licences as documented alongside them (for example, the [RPO reference vectors](crates/xcr-stark/tests/vectors/rpo/README.md)).
* **Standalone Brand Renderer:** The offline asset utility in `assets/brand/render` is an isolated workspace that depends on the external `resvg` crate to rasterise brand graphics; it is never compiled into any Credits node, library, or wallet binary.
* **Downstream Client Repositories:** Platform SDKs and UI libraries used by client applications are documented in their respective repositories: [`xcr-desktop`](https://github.com/xcr-org/xcr-desktop), [`xcr-ios`](https://github.com/xcr-org/xcr-ios), [`xcr-android`](https://github.com/xcr-org/xcr-android), and [`xcr-ui`](https://github.com/xcr-org/xcr-ui).