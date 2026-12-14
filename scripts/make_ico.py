#!/usr/bin/env python3
"""Pack rendered PNGs into the .ico Windows draws a binary's icon from.

    python3 scripts/make_ico.py out.ico 16=16.png 32=32.png 256=256.png

`scripts/make-icon` is the caller: it renders each size from `icon.svg` with a headless Chromium and
hands the files here. Sizes up to 128 px are stored as 32-bit bitmaps (what `LoadImageW` reads into
an `HICON` without a decoder) and anything larger as the PNG itself, which is the format Windows has
accepted for the 256 px entry since Vista. Rune reads the same resource at 32 and 128 px, so those
two must stay bitmaps: `rune::platform::app_icon` asks `LoadImageW` for the 256 px image through WIC
and never for one that is PNG-compressed and larger than 128 px.

Only what a browser writes is understood — 8-bit greyscale, RGB or RGBA, non-interlaced — which is
exactly Chrome's output here, so there is no image library to depend on.
"""

import struct
import sys
import zlib

STRUCT_BITMAPINFOHEADER = 40


def read_png(path):
    """(width, height, RGBA bytes) for an 8-bit greyscale, RGB or RGBA PNG."""
    data = open(path, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit(f"make_ico: {path} is not a PNG")
    pos, header, idat = 8, None, bytearray()
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        kind = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            idat += body
        elif kind == b"IEND":
            break
    if header is None:
        raise SystemExit(f"make_ico: {path} has no IHDR")
    width, height, depth, colour, _, _, interlace = header
    if depth != 8 or interlace != 0 or colour not in (0, 2, 6):
        raise SystemExit(
            f"make_ico: {path} is depth {depth}, colour type {colour}, interlace {interlace}; "
            "only 8-bit greyscale/RGB/RGBA without interlacing is understood"
        )
    channels = {0: 1, 2: 3, 6: 4}[colour]
    raw = zlib.decompress(bytes(idat))
    stride = width * channels
    rows, prior = [], bytearray(stride)
    for y in range(height):
        start = y * (stride + 1)
        filter_kind = raw[start]
        row = bytearray(raw[start + 1:start + 1 + stride])
        for i in range(stride):
            left = row[i - channels] if i >= channels else 0
            up = prior[i]
            corner = prior[i - channels] if i >= channels else 0
            if filter_kind == 1:
                row[i] = (row[i] + left) & 0xFF
            elif filter_kind == 2:
                row[i] = (row[i] + up) & 0xFF
            elif filter_kind == 3:
                row[i] = (row[i] + (left + up) // 2) & 0xFF
            elif filter_kind == 4:
                p = left + up - corner
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - corner)
                row[i] = (row[i] + (left if pa <= pb and pa <= pc else up if pb <= pc else corner)) & 0xFF
            elif filter_kind != 0:
                raise SystemExit(f"make_ico: {path} uses PNG filter {filter_kind}")
        rows.append(bytes(row))
        prior = row
    pixels = bytearray()
    for row in rows:
        for x in range(width):
            sample = row[x * channels:(x + 1) * channels]
            if channels == 1:
                pixels += bytes((sample[0], sample[0], sample[0], 0xFF))
            elif channels == 3:
                pixels += sample + b"\xff"
            else:
                pixels += sample
    return width, height, pixels


def bitmap_entry(width, height, rgba):
    """One .ico image as a bottom-up 32-bit DIB: colour rows, then the 1-bit AND mask."""
    xor = bytearray()
    for y in range(height - 1, -1, -1):
        for x in range(width):
            r, g, b, a = rgba[(y * width + x) * 4:(y * width + x + 1) * 4]
            xor += bytes((b, g, r, a))
    # 32-bit images carry their transparency in the alpha channel, but the mask is still part of the
    # format and some loaders read past the colour rows without it: all zeroes means "draw every
    # pixel", and the alpha decides what shows.
    mask_stride = ((width + 31) // 32) * 4
    mask = bytes(mask_stride * height)
    header = struct.pack(
        "<IiiHHIIiiII",
        STRUCT_BITMAPINFOHEADER,
        width,
        height * 2,  # colour rows + mask rows, which is how a DIB in an .ico reports its height
        1,
        32,
        0,  # BI_RGB
        len(xor),
        0,
        0,
        0,
        0,
    )
    return header + bytes(xor) + mask


def main(argv):
    if len(argv) < 3 or not argv[1].endswith(".ico"):
        raise SystemExit(__doc__.strip().splitlines()[2].strip())
    out, pairs = argv[1], argv[2:]
    images = []
    for pair in pairs:
        size, _, path = pair.partition("=")
        if not path:
            raise SystemExit(f"make_ico: {pair} is not SIZE=PNG")
        size = int(size)
        width, height, rgba = read_png(path)
        if (width, height) != (size, size):
            raise SystemExit(f"make_ico: {path} is {width}x{height}, not {size}x{size}")
        payload = open(path, "rb").read() if size > 128 else bitmap_entry(width, height, rgba)
        images.append((size, payload))
    images.sort(key=lambda image: image[0])
    directory = struct.pack("<HHH", 0, 1, len(images))  # reserved, type 1 (icon), count
    offset = 6 + 16 * len(images)
    entries, blobs = bytearray(), bytearray()
    for size, payload in images:
        # 256 px is 0 in a byte-wide field, the format's own way of spelling it.
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(payload), offset)
        blobs += payload
        offset += len(payload)
    with open(out, "wb") as handle:
        handle.write(directory + bytes(entries) + bytes(blobs))
    print(f"make_ico: {out} ({len(images)} images: {', '.join(str(s) for s, _ in images)} px)")


if __name__ == "__main__":
    main(sys.argv)
