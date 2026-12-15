#!/usr/bin/env python3
"""Check one icon PNG that `scripts/make-icon` rendered before it goes into an icon file.

A rasteriser that mislays the artwork is silent: the file still decodes, and the failure only
shows up later as a broken Dock/Finder icon (macOS scales the offending representation into its
plate, so a shifted render reads as "half the icon"). Every render is therefore checked here:

  * it must be exactly the pixel size the icon set slot asks for,
  * it must contain something,
  * its content must sit centred in the canvas to within a pixel or so, and
  * it must fill most of the canvas — the master SVG is a full-bleed tile, so a small shape
    means the vector was scaled to the wrong box.

Usage:
  scripts/check_icon_png.py <pixels> <file.png>

Exit status is 1 with a one-line reason on stderr when the render is not usable.
"""

import struct
import sys
import zlib


def read_png(path):
    """Returns (width, height, channels, rows) for an 8-bit PNG, rejecting everything else."""
    data = open(path, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    pos = 8
    compressed = b""
    width = height = bit_depth = color_type = None
    while pos < len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        kind = data[pos + 4 : pos + 8]
        body = data[pos + 8 : pos + 8 + length]
        if kind == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", body[:10])
            if bit_depth != 8:
                raise ValueError(f"{bit_depth}-bit PNG (only 8-bit is rendered here)")
            if color_type not in (2, 6):
                raise ValueError(f"colour type {color_type} (only RGB/RGBA is rendered here)")
        elif kind == b"IDAT":
            compressed += body
        pos += 12 + length
    if width is None:
        raise ValueError("no IHDR")

    channels = 4 if color_type == 6 else 3
    stride = width * channels
    raw = zlib.decompress(compressed)
    rows = []
    previous = bytearray(stride)
    i = 0
    for _ in range(height):
        filter_type = raw[i]
        i += 1
        line = bytearray(raw[i : i + stride])
        i += stride
        if filter_type == 1:
            for x in range(channels, stride):
                line[x] = (line[x] + line[x - channels]) & 255
        elif filter_type == 2:
            for x in range(stride):
                line[x] = (line[x] + previous[x]) & 255
        elif filter_type == 3:
            for x in range(stride):
                left = line[x - channels] if x >= channels else 0
                line[x] = (line[x] + (left + previous[x]) // 2) & 255
        elif filter_type == 4:
            for x in range(stride):
                left = line[x - channels] if x >= channels else 0
                up = previous[x]
                up_left = previous[x - channels] if x >= channels else 0
                estimate = left + up - up_left
                to_left = abs(estimate - left)
                to_up = abs(estimate - up)
                to_up_left = abs(estimate - up_left)
                nearest = left if (to_left <= to_up and to_left <= to_up_left) else (
                    up if to_up <= to_up_left else up_left)
                line[x] = (line[x] + nearest) & 255
        elif filter_type != 0:
            raise ValueError(f"bad row filter {filter_type}")
        rows.append(bytes(line))
        previous = line
    return width, height, channels, rows


def content_bbox(width, height, channels, rows):
    """The smallest box holding every pixel with any alpha (RGB PNGs count as opaque)."""
    left = top = None
    right = bottom = -1
    for y in range(height):
        row = rows[y]
        for x in range(width):
            alpha = row[x * channels + 3] if channels == 4 else 255
            if alpha:
                if left is None or x < left:
                    left = x
                if x > right:
                    right = x
                if top is None:
                    top = y
                bottom = y
    if left is None:
        return None
    return left, top, right, bottom


def main():
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        return 2
    pixels = int(sys.argv[1])
    path = sys.argv[2]
    try:
        width, height, channels, rows = read_png(path)
    except (OSError, ValueError, zlib.error) as error:
        print(f"check_icon_png: {path}: {error}", file=sys.stderr)
        return 1
    if (width, height) != (pixels, pixels):
        print(f"check_icon_png: {path}: {width}×{height}, expected {pixels}×{pixels}", file=sys.stderr)
        return 1
    box = content_bbox(width, height, channels, rows)
    if box is None:
        print(f"check_icon_png: {path}: renders nothing (every pixel is transparent)", file=sys.stderr)
        return 1
    left, top, right, bottom = box
    right_margin = width - 1 - right
    bottom_margin = height - 1 - bottom
    tolerance = max(1, round(pixels / 128))
    if abs(left - right_margin) > tolerance or abs(top - bottom_margin) > tolerance:
        print(
            f"check_icon_png: {path}: the artwork is not centred — margins left {left}, right"
            f" {right_margin}, top {top}, bottom {bottom_margin}; the rasteriser drew the SVG"
            " shifted or clipped",
            file=sys.stderr,
        )
        return 1
    width_used = right - left + 1
    height_used = bottom - top + 1
    if width_used * 2 < width or height_used * 2 < height:
        print(
            f"check_icon_png: {path}: the artwork fills only {width_used}×{height_used} of"
            f" {width}×{height}; the master SVG is a full-bleed tile, so this render was scaled"
            " to the wrong box",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
