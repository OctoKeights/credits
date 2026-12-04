# Build attestations

Independent builders' signed results for each release of xcr-core
(docs/REPRODUCIBLE_BUILDS.md on `main`):

    <tag>/<builder>/SHA256SUMS       what contrib/repro/build.sh produced for <tag>
    <tag>/<builder>/SHA256SUMS.sig   ssh-keygen -Y sign, namespace "xcr-build"

Only builders listed in `contrib/repro/builders/allowed_signers` on `main` count.
Add your build with `contrib/repro/attest.sh` and a pull request to this branch.
`contrib/repro/check-builds.sh <tag>` checks them; the release keyholders sign a
release only when at least three agree with its files.
