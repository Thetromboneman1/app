#!/usr/bin/env python3
"""Keep only the arm64 slice of every fat Mach-O file in an IPA.

    python3 cloud/scripts/thin_ipa.py --ipa in.ipa --out out.ipa

sign_ipa_linux.py checks thin arm64 files only. YouTube ships one Swift library
with an arm64e slice too, which App Store style arm64 apps never load.
"""
from __future__ import annotations

import argparse
import struct
import sys
import zipfile
from pathlib import Path

CPU_ARM64, SUBTYPE_MASK, SUBTYPE_ARM64_ALL = 0x0100000C, 0x00FFFFFF, 0
MH_MAGIC_64 = b"\xcf\xfa\xed\xfe"


def thin(data: bytes) -> bytes:
    """The arm64 slice of a fat file; any other data comes back unchanged."""
    if data[:4] == b"\xca\xfe\xba\xbe":
        entry, size = ">5I", 20
    elif data[:4] == b"\xca\xfe\xba\xbf":
        entry, size = ">2I2Q2I", 32
    else:
        return data
    for index in range(struct.unpack_from(">I", data, 4)[0]):
        cpu, subtype, offset, length = struct.unpack_from(entry, data, 8 + index * size)[:4]
        if cpu == CPU_ARM64 and subtype & SUBTYPE_MASK == SUBTYPE_ARM64_ALL:
            piece = data[offset:offset + length]
            if len(piece) != length or piece[:4] != MH_MAGIC_64:
                raise ValueError("damaged arm64 slice")
            return piece
    raise ValueError("no arm64 slice")


def thin_ipa(source: Path, out: Path) -> list[str]:
    changed = []
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(out, "w") as new:
        for info in old.infolist():
            data = old.read(info)
            try:
                kept = thin(data)
            except ValueError as error:
                raise ValueError(f"{info.filename}: {error}") from None
            if kept is not data:
                changed.append(info.filename)
            new.writestr(info, kept)  # info keeps the file's mode and symlink bit
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        changed = thin_ipa(args.ipa, args.out)
    except ValueError as error:
        print(f"::error title=Thin IPA::{error}", flush=True)
        return 2
    print(f"Kept only arm64 in {len(changed)} file(s): {', '.join(changed) or 'none needed it'}.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
