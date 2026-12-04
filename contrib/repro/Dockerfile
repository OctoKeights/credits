## ============================================================================================== ##
##                          ..::-----::..                                                         ##
##                    ..::--=============--::..                     CREDITS (XCR)                 ##
##              ..::--=========================--::..               ----------------------------- ##
##        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  ##
##  ..::--==================-------------==================--::..                                 ##
## :==================-------------------------==================:  INTEGRITY                     ##
## :==============---------------------------------==============:  INNOVATION                    ##
## :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           ##
## :=========--------###---------------------###--------=========:                                ##
## :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      ##
## :=========--------#####-----------------#####--------=========:  Apache-2.0                    ##
## :=================#####=================#####=================:  Copyright (c) 2026 Credits    ##
## :---------======###############################======---------:                                ##
## :---------======###############################======---------:  ----------------------------- ##
## :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci ##
## :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy ##
##  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe ##
##  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs ##
##  :----------=============######+######=============----------:   xgdo xgfu                     ##
##   :----------=============###########=============----------:    ----------------------------- ##
##    :----------=============#########=============----------:                                   ##
##     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  ##
##      :-----------============#####============-----------:                                     ##
##        :-----------===========###===========-----------:                                       ##
##         :------------==========#==========------------:                                        ##
##           :-------------===============-------------:                                          ##
##             ::---------------=====---------------::                                            ##
##                ::-------------------------------::                                             ##
##                   ::-------------------------::                                                ##
##                       :::---------------:::                                                    ##
##                            :::::::::::                                                         ##
## ============================================================================================== ##

# The locked build environment for reproducible releases of xcr-core (docs/REPRODUCIBLE_BUILDS.md).
#
# Everything that can change the bytes of a release binary is fixed here:
#   - the base system: a Debian 12 image named by its digest, not by a tag that can move;
#   - every package installed on top: taken from snapshot.debian.org at one instant, so the same
#     compiler, linker, C library and MinGW files are installed whenever and wherever this is built;
#   - Rust: rustup-init checked against a pinned SHA-256, and the 1.100.1 release checked against
#     the pinned SHA-256 of its channel manifest, which in turn lists the hash of every component.
#
# The image itself is not meant to be byte-identical (Docker records when layers were made); the
# files in it are, and they are all a build reads. contrib/repro/build.sh builds this image and
# runs contrib/repro/build-inside.sh in it.
#
# To move to a newer Rust or Debian, change the ARGs below in one reviewed commit, and let
# .github/workflows/reproducible.yml show that two independent builds still agree.

FROM docker.io/library/debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# The moment of the Debian archive the packages come from (the base image's own snapshot).
ARG DEBIAN_SNAPSHOT=20261123T000000Z
ARG RUST_VERSION=1.100.1
ARG RUST_CHANNEL_SHA256=5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_INIT_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    TZ=UTC \
    RUSTUP_HOME=/opt/rustup \
    PATH=/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# apt checks the archive's signatures with the keyring already in the image, so plain HTTP is
# safe. Snapshot Release files are past their "Valid-Until" date by design.
RUN set -eu; \
    rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; \
    printf '%s\n' \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm main" \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm-updates main" \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} bookworm-security main" \
      > /etc/apt/sources.list; \
    printf '%s\n' 'Acquire::Retries "5";' 'Acquire::http::Timeout "60";' > /etc/apt/apt.conf.d/80-snapshot; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl git xz-utils \
      gcc libc6-dev binutils \
      gcc-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu \
      gcc-mingw-w64-x86-64-win32 binutils-mingw-w64-x86-64; \
    rm -rf /var/lib/apt/lists/*; \
    git config --system --add safe.directory '*'; \
    mkdir -m 1777 /build

# Rust: a pinned rustup, then the pinned release. rustup checks every component it downloads
# against the hashes in the channel manifest, and the manifest is checked against ours first.
RUN set -eu; \
    curl --proto '=https' --tlsv1.2 -sSf -o /tmp/rustup-init \
      "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"; \
    echo "${RUSTUP_INIT_SHA256}  /tmp/rustup-init" | sha256sum -c -; \
    curl --proto '=https' --tlsv1.2 -sSf -o /tmp/channel.toml \
      "https://static.rust-lang.org/dist/channel-rust-${RUST_VERSION}.toml"; \
    echo "${RUST_CHANNEL_SHA256}  /tmp/channel.toml" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    CARGO_HOME=/opt/cargo /tmp/rustup-init -y --no-modify-path --profile minimal \
      --default-toolchain "${RUST_VERSION}" \
      --target aarch64-unknown-linux-gnu --target x86_64-pc-windows-gnu; \
    rm -f /tmp/rustup-init /tmp/channel.toml; \
    chmod -R a+rX /opt/rustup /opt/cargo; \
    rustc --version; \
    echo "${RUST_VERSION}" > /opt/xcr-repro-rust-version

ENV CARGO_HOME=/cargo
