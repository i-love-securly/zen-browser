#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

"""
salt_binary.py, change a Windows PE file's hash without changing its behavior.

Two behavior-preserving mutations are available:

  * overlay (default): append random bytes after the end of the file. The
    Windows loader maps sections from the PE headers and ignores trailing
    data, so the program runs identically while its file SHA-256 changes.

  * --timestamp: also randomize the COFF header TimeDateStamp, which is not
    used at runtime. This changes the hash of the PE *image* too, covering
    filters that hash only the image rather than the whole file. NOTE: the
    timestamp is inside the Authenticode-signed region, so use --timestamp
    only on unsigned binaries or when salting *before* signing.

Appending at EOF lands after the certificate table (which is last in a signed
PE), so an overlay-only salt leaves an existing Authenticode signature valid.

Usage:
  python3 scripts/salt_binary.py <file> [--timestamp] [--min N] [--max N] [--force]
"""

import argparse
import hashlib
import os
import random
import struct
import sys
import time
import uuid

PE_SIG = b"PE\0\0"


def sha256_file(path, chunk_size=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk_size), b""):
            h.update(block)
    return h.hexdigest()


def pe_timestamp_offset(path):
    """Return the file offset of the COFF TimeDateStamp, or raise ValueError."""
    with open(path, "rb") as f:
        if f.read(2) != b"MZ":
            raise ValueError("not a PE (missing 'MZ' DOS header)")
        f.seek(0x3C)
        e_lfanew = struct.unpack("<I", f.read(4))[0]
        f.seek(e_lfanew)
        if f.read(4) != PE_SIG:
            raise ValueError("not a PE (missing 'PE\\0\\0' signature)")
    # IMAGE_NT_HEADERS: 4-byte signature, then IMAGE_FILE_HEADER whose
    # TimeDateStamp is the 2nd DWORD (offset +8 from the PE signature).
    return e_lfanew + 8


def main():
    ap = argparse.ArgumentParser(
        description="Change a PE file's hash without changing its behavior."
    )
    ap.add_argument("file", help="path to the .exe/.dll to salt (modified in place)")
    ap.add_argument(
        "--timestamp",
        action="store_true",
        help="also randomize the COFF TimeDateStamp (breaks Authenticode if done after signing)",
    )
    ap.add_argument("--min", type=int, default=16, dest="minb",
                    help="minimum overlay bytes (default 16)")
    ap.add_argument("--max", type=int, default=4096, dest="maxb",
                    help="maximum overlay bytes (default 4096)")
    ap.add_argument("--force", action="store_true",
                    help="proceed even if the file does not look like a PE")
    args = ap.parse_args()

    path = args.file
    if not os.path.isfile(path):
        sys.exit(f"error: no such file: {path}")
    if args.maxb < args.minb:
        sys.exit("error: --max must be >= --min")

    ts_offset = None
    try:
        ts_offset = pe_timestamp_offset(path)
    except ValueError as ex:
        if not args.force:
            sys.exit(f"refusing: {ex} (use --force to override)")
        print(f"warning: {ex}; continuing due to --force", file=sys.stderr)

    before = sha256_file(path)
    before_size = os.path.getsize(path)

    ts_changed = False
    if args.timestamp and ts_offset is not None:
        with open(path, "r+b") as f:
            f.seek(ts_offset)
            f.write(struct.pack("<I", random.getrandbits(32)))
        ts_changed = True

    n = random.randint(args.minb, args.maxb)
    marker = f"\nZENSALT:{uuid.uuid4().hex}:{int(time.time())}\n".encode("ascii")
    with open(path, "ab") as f:
        f.write(marker)
        f.write(os.urandom(n))

    after = sha256_file(path)
    after_size = os.path.getsize(path)

    print(f"file:          {path}")
    print(f"timestamp:     {'randomized' if ts_changed else 'unchanged'}")
    print(f"overlay:       {len(marker) + n} bytes appended")
    print(f"size:          {before_size} -> {after_size}")
    print(f"sha256 before: {before}")
    print(f"sha256 after:  {after}")

    if before == after:
        sys.exit("error: hash did not change")


if __name__ == "__main__":
    main()
