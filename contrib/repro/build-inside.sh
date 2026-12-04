#!/bin/sh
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

# Builds the release binaries of xcr-core reproducibly. It runs inside the locked environment of
# contrib/repro/Dockerfile; contrib/repro/build.sh starts it there. Anyone who runs it for the
# same commit gets the same bytes, and SHA256SUMS lists them (docs/REPRODUCIBLE_BUILDS.md).
#
# Environment (all optional):
#   XCR_SRC        the repository, mounted read-only (default /xcr)
#   XCR_OUT        where results go (default /out); the binaries land in $XCR_OUT/dist
#   XCR_REF        the tag or commit to build (default: HEAD of $XCR_SRC)
#   XCR_TARGETS    which of linux-x86_64 linux-aarch64 windows-x86_64 (default: all three)
#   XCR_JOBS       cargo's --jobs (default: all cores); the result must not depend on it
#
# What makes the output reproducible:
#   - the source is a fresh checkout of one commit, so nothing in the builder's working tree
#     (uncommitted changes, line-ending conversion, ignored files) reaches the build;
#   - the toolchain and every system file come from the pinned image;
#   - the source, cargo's home, the target folder and the temporary folder are at fixed paths
#     inside the container (/build/...), whatever the builder mounts where, and the compiler
#     remaps them to /xcr, /cargo and /target. Fixed paths matter beyond what the compiler writes:
#     the MinGW linker orders the Windows import tables by the path of each input file, and
#     rustc's import libraries live in a randomly named temporary folder, so a target folder
#     that sorts before /tmp on one machine and after it on another reorders them;
#   - SOURCE_DATE_EPOCH is the commit's time, and the Windows linker writes no timestamp;
#   - cargo builds with --locked, no incremental state, and one fixed set of packages, so
#     feature unification is the same every time;
#   - archives are packed in name order with fixed times, owners and modes, and gzip -n.
#
# Windows executables are checked before they are Authenticode-signed: the signed file differs
# from the built one only by the signature, and contrib/repro/strip-authenticode.py (or
# `xcr-release-verify --build-sums`) removes it again for comparison.
set -eu

SRC="${XCR_SRC:-/xcr}"
OUT="${XCR_OUT:-/out}"
# Fixed paths inside the container; see above.
BUILD=/build/xcr
TARGETS="${XCR_TARGETS:-linux-x86_64 linux-aarch64 windows-x86_64}"
# The newest glibc symbol version a Linux binary may need: Ubuntu 22.04's 2.35, so the binaries
# run on the systems the install scripts support.
MAX_GLIBC=2.35

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

want="$(cat /opt/xcr-repro-rust-version 2>/dev/null || true)"
[ -n "$want" ] || die "run this inside the image of contrib/repro/Dockerfile (contrib/repro/build.sh does that)"
rustc --version | grep -q "^rustc $want " || die "rustc is not $want"

# Nothing from the caller's environment may steer the compiler.
unset RUSTFLAGS RUSTDOCFLAGS CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER \
    CARGO_BUILD_RUSTC_WRAPPER GITHUB_SHA XCR_GIT_SHA XCR_BUILD_NUMBER CARGO_BUILD_TARGET 2>/dev/null || true
export TZ=UTC LC_ALL=C.UTF-8 CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never
umask 022

# 1. A clean checkout of exactly one commit.
ref="${XCR_REF:-HEAD}"
commit="$(git -C "$SRC" rev-parse --verify "$ref^{commit}")" || die "$ref is not a commit in $SRC"
rm -rf "$BUILD"
mkdir -p "$(dirname "$BUILD")"
git -c core.autocrlf=false -c advice.detachedHead=false clone --quiet --no-local --no-checkout "$SRC" "$BUILD"
git -C "$BUILD" -c core.autocrlf=false checkout --quiet --detach "$commit"
SOURCE_DATE_EPOCH="$(git -C "$BUILD" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH
# The version string's commit (crates/xcr-types/build.rs) comes from here, not from CI.
export XCR_GIT_SHA="$commit"
say "Building $commit (commit time $SOURCE_DATE_EPOCH) with $(rustc --version)"

export CARGO_HOME=/build/cargo CARGO_TARGET_DIR=/build/target TMPDIR=/build/tmp
mkdir -p "$CARGO_HOME" "$CARGO_TARGET_DIR" "$TMPDIR"
remap="--remap-path-prefix=$BUILD=/xcr --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$remap"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$remap"
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-win32
# GNU ld otherwise writes the link time into the PE header.
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="$remap -C link-arg=-Wl,--no-insert-timestamp"
export CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc-win32 AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar

jobs=""
[ -n "${XCR_JOBS:-}" ] && jobs="--jobs $XCR_JOBS"

DIST="$OUT/dist"
rm -rf "$DIST"
mkdir -p "$DIST"

# Archives that come out the same every time: name order, the commit's time, root owner, and
# modes that don't depend on anyone's umask.
det_tar() { # <out.tar.gz> <dir> <entries...>
    archive="$1"; dir="$2"; shift 2
    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
        --mode='u=rwX,go=rX' --format=gnu -C "$dir" -cf - "$@" | gzip -9 -n > "$archive"
}

# Zeroes a PE file's CheckSum field and pads it to a multiple of 8 bytes. Authenticode signing
# rewrites the checksum and appends the signature at an 8-byte boundary, so in this form the
# signed file minus its signature is byte-for-byte the built one (strip-authenticode.py).
pe_canonical() {
    f="$1"
    [ "$(dd if="$f" bs=1 count=2 2>/dev/null)" = MZ ] || die "$f is not a PE file"
    lfanew="$(od -An -t u4 -j 60 -N 4 "$f" | tr -d ' ')"
    [ "$(dd if="$f" bs=1 skip="$lfanew" count=2 2>/dev/null)" = PE ] || die "$f has no PE header"
    printf '\000\000\000\000' | dd of="$f" bs=1 seek=$((lfanew + 88)) conv=notrunc 2>/dev/null
    size="$(wc -c < "$f")"
    pad=$(( (8 - size % 8) % 8 ))
    [ "$pad" -eq 0 ] || head -c "$pad" /dev/zero >> "$f"
}

glibc_check() { # <objdump> <binary>
    newest="$("$1" -T "$2" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)"
    [ -n "$newest" ] || die "$2 needs no glibc symbols? (objdump found none)"
    [ "$(printf '%s\n%s\n' "$newest" "$MAX_GLIBC" | sort -V | tail -n 1)" = "$MAX_GLIBC" ] ||
        die "$2 needs glibc $newest; releases may need at most $MAX_GLIBC"
}

# 2. Build. The same packages and binaries every time, for every target.
for label in $TARGETS; do
    case "$label" in
        linux-x86_64) triple=x86_64-unknown-linux-gnu; ext=""; objdump=objdump ;;
        linux-aarch64) triple=aarch64-unknown-linux-gnu; ext=""; objdump=aarch64-linux-gnu-objdump ;;
        windows-x86_64) triple=x86_64-pc-windows-gnu; ext=".exe"; objdump="" ;;
        *) die "unknown target $label" ;;
    esac
    say "Building for $label ($triple)"
    # shellcheck disable=SC2086 # $jobs is empty or "--jobs N"
    (cd "$BUILD" && cargo build --release --locked $jobs --target "$triple" \
        -p xcr-node -p xcr-cli -p xcr-release \
        --bin xcr-node --bin xcr-cli --bin xcr-release-verify)
    mkdir -p "$DIST/$label"
    for bin in xcr-node xcr-cli xcr-release-verify; do
        install -m 0755 "$CARGO_TARGET_DIR/$triple/release/$bin$ext" "$DIST/$label/$bin$ext"
        if [ -n "$ext" ]; then
            pe_canonical "$DIST/$label/$bin$ext"
        else
            glibc_check "$objdump" "$DIST/$label/$bin"
        fi
    done
done

# 3. The Linux archives the release publishes, which the release authority signs.
stage="$(mktemp -d)"
for label in $TARGETS; do
    case "$label" in linux-*) ;; *) continue ;; esac
    arch="${label#linux-}"
    # The node-only download (scripts/package-node.sh makes the same archive in CI).
    mkdir -p "$stage/node-$arch"
    install -m 0755 "$DIST/$label/xcr-node" "$stage/node-$arch/xcr-node"
    install -m 0644 "$BUILD/LICENSE" "$stage/node-$arch/LICENSE"
    det_tar "$DIST/xcr-node-linux-$arch.tar.gz" "$stage/node-$arch" LICENSE xcr-node
done
# The full download, named after the tag, when a tag was built.
tag=""
if [ -n "${XCR_REF:-}" ] && git -C "$SRC" rev-parse -q --verify "refs/tags/$XCR_REF" >/dev/null; then
    tag="$XCR_REF"
fi
case " $TARGETS " in *" linux-x86_64 "*) full=1 ;; *) full="" ;; esac
if [ -n "$tag" ] && [ -n "$full" ]; then
    name="credits-$tag-linux-x86_64"
    mkdir -p "$stage/$name"
    install -m 0755 "$DIST/linux-x86_64/xcr-node" "$DIST/linux-x86_64/xcr-cli" "$stage/$name/"
    for f in README.md TRADEMARK.md BUILD_NUMBER LICENSE; do install -m 0644 "$BUILD/$f" "$stage/$name/"; done
    git -C "$BUILD" archive --format=tar HEAD docs | tar -xf - -C "$stage/$name"
    det_tar "$DIST/$name.tar.gz" "$stage" "$name"
fi
rm -rf "$stage"

# 4. The list the builders sign.
(cd "$DIST" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
say "Done. $DIST/SHA256SUMS:"
cat "$DIST/SHA256SUMS"
