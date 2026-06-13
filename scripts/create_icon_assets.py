#!/usr/bin/env python3
"""Create MLRC macOS icon assets from a 1024x1024 PNG master.

This intentionally uses only the Python standard library so the icon pipeline
does not add project dependencies.
"""

from __future__ import annotations

import argparse
import struct
import subprocess
import zlib
from pathlib import Path


PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def read_png_rgb(path: Path) -> tuple[int, int, bytearray]:
    data = path.read_bytes()
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("Input is not a PNG file")

    offset = len(PNG_SIGNATURE)
    width = height = color_type = bit_depth = None
    compressed = bytearray()

    while offset < len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        chunk_type = data[offset + 4 : offset + 8]
        chunk_data = data[offset + 8 : offset + 8 + length]
        offset += 12 + length

        if chunk_type == b"IHDR":
            width, height, bit_depth, color_type, _, _, _ = struct.unpack(">IIBBBBB", chunk_data)
        elif chunk_type == b"IDAT":
            compressed.extend(chunk_data)
        elif chunk_type == b"IEND":
            break

    if width is None or height is None or bit_depth != 8 or color_type not in (2, 6):
        raise ValueError("Expected an 8-bit RGB or RGBA PNG")

    channels = 3 if color_type == 2 else 4
    raw = zlib.decompress(bytes(compressed))
    stride = width * channels
    pixels = bytearray(width * height * 4)
    prior = bytearray(stride)
    position = 0

    for y in range(height):
        filter_type = raw[position]
        position += 1
        scanline = bytearray(raw[position : position + stride])
        position += stride
        reconstructed = bytearray(stride)

        for x in range(stride):
            left = reconstructed[x - channels] if x >= channels else 0
            up = prior[x]
            upper_left = prior[x - channels] if x >= channels else 0

            if filter_type == 0:
                value = scanline[x]
            elif filter_type == 1:
                value = scanline[x] + left
            elif filter_type == 2:
                value = scanline[x] + up
            elif filter_type == 3:
                value = scanline[x] + ((left + up) // 2)
            elif filter_type == 4:
                predictor = paeth(left, up, upper_left)
                value = scanline[x] + predictor
            else:
                raise ValueError(f"Unsupported PNG filter type: {filter_type}")

            reconstructed[x] = value & 0xFF

        for x in range(width):
            src = x * channels
            dst = (y * width + x) * 4
            pixels[dst : dst + 3] = reconstructed[src : src + 3]
            pixels[dst + 3] = reconstructed[src + 3] if channels == 4 else 255

        prior = reconstructed

    return width, height, pixels


def paeth(left: int, up: int, upper_left: int) -> int:
    p = left + up - upper_left
    pa = abs(p - left)
    pb = abs(p - up)
    pc = abs(p - upper_left)
    if pa <= pb and pa <= pc:
        return left
    if pb <= pc:
        return up
    return upper_left


def write_png_rgba(path: Path, width: int, height: int, pixels: bytearray) -> None:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(pixels[y * stride : (y + 1) * stride])

    def chunk(chunk_type: bytes, chunk_data: bytes) -> bytes:
        body = chunk_type + chunk_data
        crc = zlib.crc32(body) & 0xFFFFFFFF
        return struct.pack(">I", len(chunk_data)) + body + struct.pack(">I", crc)

    png = bytearray(PNG_SIGNATURE)
    png.extend(chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)))
    png.extend(chunk(b"IDAT", zlib.compress(bytes(raw), level=9)))
    png.extend(chunk(b"IEND", b""))
    path.write_bytes(png)


def rounded_alpha(x: int, y: int, width: int, height: int, radius: float, feather: float) -> int:
    px = x + 0.5
    py = y + 0.5
    dx = max(radius - px, 0, px - (width - radius))
    dy = max(radius - py, 0, py - (height - radius))
    distance = (dx * dx + dy * dy) ** 0.5
    if distance <= radius - feather:
        return 255
    if distance >= radius:
        return 0
    return max(0, min(255, round(255 * (radius - distance) / feather)))


def apply_rounded_mask(input_path: Path, output_path: Path, radius_ratio: float = 0.205) -> None:
    width, height, pixels = read_png_rgb(input_path)
    if width != height:
        raise ValueError("Icon master must be square")
    radius = width * radius_ratio
    feather = max(2.0, width * 0.006)
    for y in range(height):
        for x in range(width):
            alpha = rounded_alpha(x, y, width, height, radius, feather)
            pixels[(y * width + x) * 4 + 3] = min(pixels[(y * width + x) * 4 + 3], alpha)
    write_png_rgba(output_path, width, height, pixels)


def run(command: list[str]) -> None:
    subprocess.run(command, check=True)


def create_icns(iconset: Path, output: Path) -> None:
    # Modern ICNS files can embed PNG payloads directly for the standard icon
    # sizes. This avoids relying on iconutil in constrained environments.
    members = [
        ("icp4", iconset / "icon_16x16.png"),
        ("icp5", iconset / "icon_32x32.png"),
        ("icp6", iconset / "icon_32x32@2x.png"),
        ("ic07", iconset / "icon_128x128.png"),
        ("ic08", iconset / "icon_256x256.png"),
        ("ic09", iconset / "icon_512x512.png"),
        ("ic10", iconset / "icon_512x512@2x.png"),
    ]
    body = bytearray()
    for icon_type, path in members:
        payload = path.read_bytes()
        body.extend(icon_type.encode("ascii"))
        body.extend(struct.pack(">I", len(payload) + 8))
        body.extend(payload)
    output.write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()

    out_dir = args.out_dir
    iconset = out_dir / "MLRC.iconset"
    out_dir.mkdir(parents=True, exist_ok=True)
    iconset.mkdir(parents=True, exist_ok=True)

    master = out_dir / "MLRC-AppIcon-1024.png"
    transparent = out_dir / "MLRC-AppIcon-1024-transparent.png"

    run(["sips", "-z", "1024", "1024", str(args.source), "--out", str(master)])
    apply_rounded_mask(master, transparent)

    sizes = [
        ("icon_16x16.png", 16),
        ("icon_16x16@2x.png", 32),
        ("icon_32x32.png", 32),
        ("icon_32x32@2x.png", 64),
        ("icon_128x128.png", 128),
        ("icon_128x128@2x.png", 256),
        ("icon_256x256.png", 256),
        ("icon_256x256@2x.png", 512),
        ("icon_512x512.png", 512),
        ("icon_512x512@2x.png", 1024),
    ]
    for filename, size in sizes:
        run(["sips", "-z", str(size), str(size), str(transparent), "--out", str(iconset / filename)])

    create_icns(iconset, out_dir / "MLRC.icns")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
