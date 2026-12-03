<p align="center"><img src="../../../../../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# NIST FIPS 203 Test Vectors (ML-KEM)

Official NIST Automated Cryptographic Validation Protocol (ACVP) test vectors for ML-KEM,
used unmodified by [`../../fips203_nist_vectors.rs`](../../fips203_nist_vectors.rs) to check
`xcr-crypto`'s from-scratch ML-KEM implementation (`src/ml_kem.rs`).

These files are US Government works published by NIST and are in the public domain.

## Source

Downloaded 2026-11-29 from the NIST ACVP-Server repository
(https://github.com/usnistgov/ACVP-Server, `master` branch, directory
`gen-val/json-files/`). The most recent upstream commit touching these vectors was
`ad33b3d9504491767f1aa76382464f3b3fa2359e` ("corrects ML-KEM encapDecap tests that included
`ek` that were longer than intended", 2026-07-28).

| File | Upstream path | SHA-256 |
|---|---|---|
| `ML-KEM-keyGen-FIPS203-internalProjection.json` | `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` | `d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b` |
| `ML-KEM-encapDecap-FIPS203-internalProjection.json` | `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` | `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f` |

## What's tested

All three parameter sets (ML-KEM-512, -768, -1024):

| Group | Cases | What it checks |
|---|---|---|
| keyGen | 75 | Seeds `(d, z)` → exact encapsulation and decapsulation key bytes |
| encapsulation | 75 | `(ek, m)` → exact ciphertext and shared secret; the ciphertext then decapsulates to the same secret |
| decapsulation | 30 | `(dk, c)` → exact shared secret, including implicit rejection of modified ciphertexts |
| encapsulationKeyCheck | 30 | FIPS 203 §7.2 modulus check accepts or rejects exactly as expected |
| decapsulationKeyCheck | 30 | FIPS 203 §7.3 hash check accepts or rejects exactly as expected |

Every case in both files is checked; none are skipped.
