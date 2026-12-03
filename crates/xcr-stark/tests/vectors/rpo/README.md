<p align="center"><img src="../../../../../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Rescue-Prime Optimized (RPO) reference sources

Upstream files used unmodified by [`../../rpo_vectors.rs`](../../rpo_vectors.rs) to check
`xcr-stark`'s RPO (`src/rpo.rs`): its round constants, MDS matrix, sponge rules and every
published test vector. They're stored byte for byte with a `.txt` suffix, so nothing treats
them as code (see `.gitattributes`). They are read as data only; nothing in them is compiled
or run.

## Source

Downloaded 2026-11-30 from Polygon Miden's `miden-crypto`
(https://github.com/0xMiden/crypto, `main` branch at commit
`3f7063d4b82e71033a57adcef8421e12662edb07`, 2026-07-31), directory
`miden-crypto/src/hash/algebraic_sponge/`. Licensed MIT or Apache-2.0 by their authors.
These files keep that upstream MIT or Apache-2.0 licence and their authors' copyright.

| File | Upstream path | What we use | SHA-256 |
|---|---|---|---|
| `rescue_mod.rs.txt` | `rescue/mod.rs` | Round constants `ARK1`, `ARK2` | `2e7d4d2a6785c9e226c043850e77b2d0818f6d24dd5f01a28478d3bd8f67247b` |
| `mds_mod.rs.txt` | `rescue/mds/mod.rs` | Full 12 x 12 MDS matrix | `db5794ef3e88803577cdfe14867a380fd3b0be4ab463289ac29a6f5e731dff99` |
| `sponge_mod.rs.txt` | `mod.rs` | State layout and `hash_elements` / `merge` rules | `5242cf0ec9234bd21cce9c3a07cddd88671d2e3a884c89dc597026292b6ba88a` |
| `rpo_tests.rs.txt` | `rescue/rpo/tests.rs` | 19 expected digests (`EXPECTED`) | `358fa2e124299f7acad68eb4d6d808abc94a090ad4d9db37a424a3fac046f7fa` |
| `generate_test_vectors.py.txt` | `rescue/rpo/generate_test_vectors.py` | Independent Python reference: its own constants, MDS row and expected digests | `b2b84cae799854536902fadfe51c1a828b9033da3fb75cf15a5f9ada7b779485` |

## What's tested

- The stored files still match the checksums above.
- Our constants equal **both** the Rust constants and the Python reference's copy.
- Our MDS product reproduces every entry of the upstream 12 x 12 matrix, and the Python
  reference's circulant row.
- `hash_elements([0..=i])` for `i = 0..18` equals all 19 published digests, and the Rust and
  Python copies of those digests agree.
- Sponge properties from the upstream tests: 8-element hash = merge, empty input hashes to
  zero, the length tag separates zero padding, and domain separation.
- Changing a single round constant makes the constant and vector tests fail.
