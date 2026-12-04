<p align="center"><img src="../../../../../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# C2SP Wycheproof Test Vectors

Project Wycheproof test vectors, used unmodified by
[`../../wycheproof_vectors.rs`](../../wycheproof_vectors.rs) to check `xcr-crypto` against
known implementation mistakes: malformed and non-canonical inputs, boundary values and
malleable ciphertexts and signatures. The differential tool (`tools/differential`) also runs
the ML-KEM-768 encapsulation, ML-DSA-65 verification and X25519 files through the reference
crates.

## License

Wycheproof is licensed under the Apache License, Version 2.0 (the same license as Credits).
[`LICENSE`](LICENSE) is the upstream license file, copied unmodified. The JSON files below
are unmodified copies; no changes were made.

## Source

Downloaded 2026-12-04 from https://github.com/C2SP/wycheproof, directory `testvectors_v1/`,
at upstream commit `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29).

| File | Cases | SHA-256 |
|---|---|---|
| `mlkem_768_test.json` | 201 | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `mlkem_768_encaps_test.json` | 265 | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_keygen_seed_test.json` | 100 | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_semi_expanded_decaps_test.json` | 9 | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `mldsa_65_verify_test.json` | 210 | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `x25519_test.json` | 518 | `35c3f5231cf25cc640b524d403461deee9e49441d5d915a3a25b2c8ff5adbe7d` |
| `chacha20_poly1305_test.json` | 325 | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` |
| `LICENSE` | | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |

The test checks each JSON file's SHA-256 before using it.

## What's tested

Every case of every file; none are skipped. Each case's expected result must match.

| Set | What it checks |
|---|---|
| ML-KEM-768 seed | `d ‖ z` → exact keys; decapsulation of valid, malleated and `strcmp`-trap ciphertexts (implicit rejection); seeds and ciphertexts of the wrong length refused |
| ML-KEM-768 encapsulation | `(ek, m)` → exact ciphertext and secret; keys whose coefficients are not reduced mod q (FIPS 203 §7.2) or have the wrong length refused, also by the stealth-address sender |
| ML-KEM-768 semi-expanded decapsulation | wrong-length keys and ciphertexts, corrupted `H(ek)` and corrupted embedded `ek` refused, by both the direct and the prepared-key path |
| ML-DSA-65 verification | valid signatures accepted; bit flips, wrong lengths, non-canonical and overflowing hint encodings, infinity-norm violations, over-long contexts and wrong-length keys refused, by both the direct and the prepared-key path |
| X25519 | RFC 7748 output for every case, including non-canonical and twist public keys; for every low-order public key (all-zero shared secret, `acceptable` in Wycheproof) the stealth-address sender refuses to pay |
| ChaCha20-Poly1305 | exact ciphertext and tag; every modified tag refused; nonces that are not 12 bytes cannot be passed (`&[u8; 12]`) |

`ed25519_test.json` is not used: `xcr-crypto` does not implement RFC 8032 Ed25519 (its
Curve25519 signatures are Credits' own Schnorr construction), so those vectors do not apply.
