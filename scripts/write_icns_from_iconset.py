#!/usr/bin/env python3
"""Write a PNG-backed ICNS file from a macOS .iconset directory."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path


ICNS_MEMBERS = [
    ("icp4", "icon_16x16.png"),
    ("icp5", "icon_32x32.png"),
    ("icp6", "icon_32x32@2x.png"),
    ("ic07", "icon_128x128.png"),
    ("ic08", "icon_256x256.png"),
    ("ic09", "icon_512x512.png"),
    ("ic10", "icon_512x512@2x.png"),
]


def create_icns(iconset: Path, output: Path) -> None:
    body = bytearray()
    for icon_type, filename in ICNS_MEMBERS:
        path = iconset / filename
        if not path.exists():
            raise FileNotFoundError(f"Missing iconset member: {path}")
        payload = path.read_bytes()
        body.extend(icon_type.encode("ascii"))
        body.extend(struct.pack(">I", len(payload) + 8))
        body.extend(payload)
    output.write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("iconset", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    create_icns(args.iconset, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
