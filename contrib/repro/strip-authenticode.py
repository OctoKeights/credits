#!/usr/bin/env python3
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

"""Prints the build hash of release files: the SHA-256 of a file as it was built, before any
Authenticode signature was added (docs/REPRODUCIBLE_BUILDS.md).

    python3 contrib/repro/strip-authenticode.py [--write DIR] FILE...

Each line has the form of `sha256sum`: "<hash>  <file>", so the output can be compared with a
release's SHA256SUMS. A file that is not a Windows PE executable is hashed as it is. For a PE
file this removes the signature the way it was added: it cuts the certificate table off the end,
clears the header entry that points at it, clears the PE checksum (which signing rewrites) and
pads the file to a multiple of 8 bytes. contrib/repro/build-inside.sh leaves every built .exe in
exactly that form, so an unsigned build and the same build signed give the same hash.

--write DIR also saves each file in that form under DIR, for a byte-by-byte comparison.

Standard library only, so it can be read in a few minutes and run without trusting anything this
project built. `xcr-release-verify --build-sums FILE...` computes the same hashes.
"""

import hashlib
import os
import struct
import sys


def unsigned_form(data: bytes) -> bytes:
    """The bytes of `data` without an Authenticode signature (unchanged if it isn't a PE file)."""
    if len(data) < 64 or data[:2] != b"MZ":
        return data
    (lfanew,) = struct.unpack_from("<I", data, 60)
    if lfanew + 24 > len(data) or data[lfanew : lfanew + 4] != b"PE\0\0":
        return data
    opt = lfanew + 24
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x10B:  # PE32
        dirs = opt + 96
    elif magic == 0x20B:  # PE32+
        dirs = opt + 112
    else:
        raise ValueError("unknown PE optional header")
    (count,) = struct.unpack_from("<I", data, dirs - 4)
    out = bytearray(data)
    out[opt + 64 : opt + 68] = b"\0\0\0\0"  # CheckSum
    if count > 4:
        sec = dirs + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY
        offset, size = struct.unpack_from("<II", data, sec)
        if size:
            if offset % 8 or offset + size != len(data) or offset < sec + 8:
                raise ValueError("the certificate table is not the last thing in the file")
            del out[offset:]
        out[sec : sec + 8] = b"\0" * 8
    out.extend(b"\0" * (-len(out) % 8))
    return bytes(out)


def main(argv):
    write = None
    files = []
    it = iter(argv)
    for arg in it:
        if arg == "--write":
            write = next(it, None)
            if write is None:
                sys.exit("--write needs a directory")
        elif arg in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            files.append(arg)
    if not files:
        sys.exit("usage: strip-authenticode.py [--write DIR] FILE...")
    status = 0
    for name in files:
        try:
            with open(name, "rb") as f:
                data = unsigned_form(f.read())
        except (OSError, ValueError, struct.error) as e:
            print(f"error: {name}: {e}", file=sys.stderr)
            status = 1
            continue
        if write:
            os.makedirs(write, exist_ok=True)
            with open(os.path.join(write, os.path.basename(name)), "wb") as f:
                f.write(data)
        print(f"{hashlib.sha256(data).hexdigest()}  {name}")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
