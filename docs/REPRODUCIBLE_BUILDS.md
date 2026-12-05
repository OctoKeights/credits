<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Reproducible builds

**Applies to:** `xcr-core` from December 2026 (and Credits Desktop, `xcr-desktop`) · **Last updated:** 4 December 2026

A release is reproducible when anyone who builds its tag gets the same bytes as the release. Then
nobody has to trust the machine that built it: several people build it on their own machines,
sign the hashes they got, and the release keyholders sign the release only when those hashes
agree with the files the release publishes. This is how Bitcoin Core has shipped since 2011, and
it is what [GOVERNANCE.md](GOVERNANCE.md) §7 requires for every node and desktop release.

This document says what is pinned, how to build a release yourself, how to sign your result as
a builder, how to check a release as a user, and how the release process depends on it.

---

## 1. What is reproduced

For a release tag `vX.Y.Z`, `contrib/repro/build-inside.sh` produces:

| File | What it is |
|---|---|
| `linux-x86_64/xcr-node`, `xcr-cli`, `xcr-release-verify` | Linux x86-64 binaries |
| `linux-aarch64/xcr-node`, `xcr-cli`, `xcr-release-verify` | Linux ARM64 binaries |
| `windows-x86_64/xcr-node.exe`, `xcr-cli.exe`, `xcr-release-verify.exe` | Windows x86-64 binaries, before their Authenticode signature |
| `xcr-node-linux-x86_64.tar.gz`, `xcr-node-linux-aarch64.tar.gz` | the node-only downloads |
| `credits-vX.Y.Z-linux-x86_64.tar.gz` | the full Linux download (node, CLI, docs) |
| `SHA256SUMS` | the SHA-256 of every file above, in `sha256sum` form |

`SHA256SUMS` is what builders sign. The Linux archives are published exactly as built, so their
hashes are the ones in the release's signed archive manifest.

**Windows is checked before signing.** The Windows executables are signed with the project's
Authenticode certificate after they are built, so Windows shows a named publisher. A signature
can't be reproduced by anyone else, so reproducibility is defined on the file before signing:
the published `.exe` minus its signature must be byte-for-byte the reproduced one. Signing
changes three things only (it appends the certificate table at an 8-byte boundary, points a
header entry at it, and rewrites the PE checksum), and the build leaves every `.exe` with a zero
checksum and a length that is a multiple of 8, so removing the signature gives back the built
file exactly. Two tools do that removal:

- `contrib/repro/strip-authenticode.py FILE...`: about 60 lines of standard-library Python, to
  read before you run it, so you can check a release without running anything this project
  built;
- `xcr-release-verify --build-sums FILE...` (`crates/xcr-release/src/build_hash.rs`).

Both print `sha256sum`-style lines to compare with `SHA256SUMS`, and both hash any other file as
it is. The release workflow checks the same thing right after signing, and fails if signing
changed anything else.

The Windows binaries are built with the `x86_64-pc-windows-gnu` target (MinGW-w64, cross-built on
Linux), not with Microsoft's MSVC toolchain. The MSVC linker and libraries can't be pinned to an
exact version or redistributed, so nobody could be sure to rebuild the same bytes later. MinGW
comes from Debian like everything else here.

## 2. The locked environment

`contrib/repro/Dockerfile` fixes everything that can change the bytes:

- **The system.** A Debian 12 image named by its digest (`debian:bookworm-20261123-slim@sha256:…`),
  not by a tag that can move.
- **Every package installed on top**, from `snapshot.debian.org` at one instant
  (`DEBIAN_SNAPSHOT=20261123T000000Z`): GCC, the C library, binutils, the ARM64 cross compiler
  and MinGW-w64. apt checks them against the Debian archive keys already in the image.
- **Rust 1.100.1**, installed by a rustup whose SHA-256 is pinned, after the release's channel
  manifest is checked against a pinned SHA-256. That manifest lists the hash of every component.

`contrib/repro/build-inside.sh` then removes everything else that could differ between machines:

- It builds a fresh checkout of one commit, so nothing in your working tree (uncommitted changes,
  Git's line-ending conversion, ignored files) reaches the build.
- The source, Cargo's home, the target folder and the temporary folder are at fixed paths inside
  the container, wherever you keep the repository and the results, and the compiler remaps them
  (`--remap-path-prefix`) to `/xcr`, `/cargo` and `/target`. The paths matter beyond what the
  compiler writes: the MinGW linker orders the Windows import tables by each input file's path,
  and Rust puts some import libraries in a randomly named temporary folder, so a target folder
  that sorts before `/tmp` on one machine and after it on another gives different bytes.
- `SOURCE_DATE_EPOCH` is the commit's time, and the Windows linker writes no timestamp
  (`--no-insert-timestamp`).
- Cargo builds with `--locked`, no incremental state, and always the same three binaries
  together, so features are unified the same way every time. The release profile already uses
  one codegen unit.
- Nothing from the caller's environment steers the compiler: `RUSTFLAGS`, wrappers and the
  version variables are cleared, and the version string's commit comes from the checkout.
- Archives are packed in name order, with the commit's time, owner 0, fixed modes and `gzip -n`.
- The Linux binaries may need at most glibc 2.35 (Ubuntu 22.04); the build fails otherwise.

The image itself is not byte-identical from one build to the next (Docker records when layers
were made); the files in it are, and they are all a build reads.

**What you still trust.** Debian's binary packages and the Rust project's release binaries.
Bitcoin Core goes further with Guix, which rebuilds its whole toolchain from a small seed; that
is a possible later step, not part of this.

## 3. Build a release yourself

You need Docker or Podman, an x86-64 machine (an ARM machine works through emulation, slowly),
about 15 GB of free disk and an hour or less. On Windows use WSL 2 with Docker Desktop; on macOS,
Docker Desktop.

```sh
git clone https://github.com/xcr-org/xcr-core && cd xcr-core
git checkout v0.5.6                # the release tag; the build environment comes from it
contrib/repro/build.sh v0.5.6      # results in ./repro-v0.5.6/dist
cat repro-v0.5.6/dist/SHA256SUMS
```

Compare your `SHA256SUMS` with the `credits-v0.5.6-build-SHA256SUMS.txt` that the release
workflow attached to the release (that is CI's own build, not an independent one) and with the
other builders' (§4). They must be identical. If they are not, keep your `dist` folder and open
an issue: a difference means something in the build is not pinned, and
[diffoscope](https://diffoscope.org) on the two files shows what.

## 4. Sign your build as a builder

```sh
contrib/repro/attest.sh repro-v0.5.6/dist/SHA256SUMS --tag v0.5.6 --key ~/.ssh/id_ed25519 --name <you>
```

It signs `SHA256SUMS` with `ssh-keygen -Y sign` in the namespace `xcr-build` (any SSH key works;
keep the same one for every release), checks the signature, and prints the two files to add to
the `build-attestations` branch of `xcr-org/xcr-core` by pull request:

```text
v0.5.6/<you>/SHA256SUMS
v0.5.6/<you>/SHA256SUMS.sig
```

The first time, it also prints the line that lists your key in
`contrib/repro/builders/allowed_signers`. A builder is added or removed only by a reviewed commit
to `main`. Only listed builders count, and they should be independent of each other: different
people, different machines, ideally different countries.

## 5. Check a release as a user

The install scripts already check a download against the release authority's signed archive
manifest ([RELEASE_AND_OPERATIONS.md](RELEASE_AND_OPERATIONS.md), *Signed release archives*), and
the keyholders signed it only after the builders agreed (§6). To check the builders yourself:

```sh
git clone https://github.com/xcr-org/xcr-core && cd xcr-core
gh release download v0.5.6 --repo xcr-org/xcr-core --dir rel --pattern 'credits-*' --pattern 'xcr-node-linux-*'
contrib/repro/check-builds.sh v0.5.6 --min 3 --release-files rel
```

`check-builds.sh` fetches the `build-attestations` branch, checks each builder's signature with
`ssh-keygen` against `allowed_signers`, requires that at least `--min` of them signed the same
`SHA256SUMS`, and then checks the release's files against it: the Linux archives byte for byte,
and the Windows executables inside the Windows archive after removing their signatures. For a
single file, `python3 contrib/repro/strip-authenticode.py xcr-node.exe` gives the line to look for
in `SHA256SUMS`. Best of all, build it yourself (§3).

## 6. How releases depend on it

1. **Every change.** `.github/workflows/reproducible.yml` builds every release binary twice, on
   two separate runners, once as a builder would (`build.sh`) and once with the source and the
   results mounted elsewhere, root instead of a normal user, other time zone and locale settings,
   and two compile jobs instead of all cores. Any byte that differs fails it. It runs when the build inputs change and
   every night, because any code change can break reproducibility (a build script that reads the
   clock, for example). It also starts each binary on Windows, Ubuntu 22.04 and Linux ARM64.
2. **The release tag.** `.github/workflows/release.yml` tests the tag, builds every binary in the
   locked environment, starts each on its platform, signs the Windows ones, checks that each
   signed file is the reproduced build plus a signature, and publishes the Linux archives as
   built and a deterministic Windows archive of the signed files.
3. **Builders** rebuild the tag and publish their signed `SHA256SUMS` (§3, §4).
4. **The keyholders** run `scripts/publish-node-release.sh <tag>`. Before anything is signed it
   runs `check-builds.sh` on the release's files and stops unless at least three listed builders
   agree and every file matches. A Mainnet release can't ask for fewer than three; a testnet
   release may (`--min-builders`). Each keyholder co-signs only after that check passed
   ([KEY_CEREMONY.md](KEY_CEREMONY.md) §7). The k-of-n signature on the archive manifest
   therefore lands only on reproduced bytes.

Credits Desktop works the same way in `xcr-desktop`: its own `contrib/repro/` builds the app for
Windows and Linux with the `xcr-cli` it carries, its CI builds twice, and
`scripts/publish-desktop-release.ps1` checks the desktop builders before it signs the update
manifest. Desktop builders sign the same way, on the `build-attestations` branch of
`xcr-org/xcr-desktop`.

**Install rule, from epoch 0.** The keys still sign the release. There is no second phase.
While a node's window is too small or too concentrated, compute cannot veto a signed release
whose shadow run agreed. Once the window is full and no author holds more than 15%, a node
installs it only when 85% of compute has signalled for that reproducible build hash
([UPGRADES.md](UPGRADES.md) §11). A signal counts only when it names a source tree and a
toolchain. `xcr-cli node-release-signal --built-binary <path>` refuses to sign unless that
file is the binary the manifest names for this machine. The signal's `toolchain_digest` is the
SHA-256 of `contrib/repro/Dockerfile` at the tag.

## 7. Changing the environment

Moving to a newer Rust or Debian is one reviewed commit that changes the `FROM` digest,
`DEBIAN_SNAPSHOT`, `RUST_VERSION`, `RUST_CHANNEL_SHA256`, or the rustup pins in
`contrib/repro/Dockerfile` (each value is printed by its source: `docker buildx imagetools
inspect`, `https://static.rust-lang.org/dist/channel-rust-<version>.toml.sha256`,
`https://static.rust-lang.org/rustup/archive/<version>/x86_64-unknown-linux-gnu/rustup-init.sha256`),
and lets `reproducible.yml` show that two builds still agree. Use the same Rust in the test jobs
of `release.yml`. Every release builds with the environment of its own tag, so an old tag can
always be rebuilt as long as Docker Hub, `snapshot.debian.org` and `static.rust-lang.org` keep
their files, which they have for over a decade.
