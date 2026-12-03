<p align="center"><img src="../../../../../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# NIST FIPS 204 Test Vectors (ML-DSA)

Official NIST Automated Cryptographic Validation Protocol (ACVP) test vectors for ML-DSA,
used unmodified by [`../../fips204_nist_vectors.rs`](../../fips204_nist_vectors.rs) to check
`xcr-crypto`'s from-scratch ML-DSA implementation (`src/ml_dsa.rs`).

These files are US Government works published by NIST and are in the public domain.

## Source

Downloaded 2026-11-29 from the NIST ACVP-Server repository
(https://github.com/usnistgov/ACVP-Server, `master` branch, directory
`gen-val/json-files/`). The most recent upstream commit touching these vectors was
`2972def23bf9f3680c2c531561ed9bdd0f1086ad` ("RELEASE/v1.1.0.43", 2026-07-20).

| File | Upstream path | SHA-256 |
|---|---|---|
| `ML-DSA-keyGen-FIPS204-internalProjection.json` | `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json` | `e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf` |
| `ML-DSA-sigGen-FIPS204-internalProjection.json` | `gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json` | `72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22` |
| `ML-DSA-sigVer-FIPS204-internalProjection.json` | `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` | `47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437` |

The `internalProjection.json` files contain each test's inputs and expected outputs together.

## What's tested

| File | Cases checked | What it checks |
|---|---|---|
| keyGen | 75 (25 per parameter set) | Seed → exact public and secret key bytes |
| sigGen | 270 (90 per parameter set) | Exact signature bytes, deterministic and hedged, through the pure (context string), internal (`M'`) and external-`μ` interfaces |
| sigVer | 135 (45 per parameter set) | Accept valid signatures; reject tampered signatures (`z`, hint, commitment) and modified messages |

The HashML-DSA (`preHash`) groups (90 sigGen and 45 sigVer cases) are skipped because Credits
doesn't implement pre-hashed signing. The test reports how many were skipped.
