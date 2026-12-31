#!/usr/bin/env python3
"""Draws the login screen's letters from the desktop's Roboto (giraffa/fonts).

The tables are checked in, so a build does not need Pillow. The format is
src/font.h's.
"""
import struct
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

LETTERS = [*range(0x20, 0x7F), *range(0x401, 0x460), 0x490, 0x491, 0x2013, 0x2014, 0x2019, 0x2022, 0x2026]
DIGITS = [ord(c) for c in "0123456789:"]
TABLES = {
    "text-15": ("Roboto-Regular.ttf", 15, LETTERS),
    "text-20": ("Roboto-Regular.ttf", 20, LETTERS),
    "title-24": ("Roboto-Regular.ttf", 24, LETTERS),
    "title-32": ("Roboto-Regular.ttf", 32, LETTERS),
    "clock-64": ("Roboto-Light.ttf", 64, DIGITS),
    "clock-96": ("Roboto-Light.ttf", 96, DIGITS),
}


def table(path, size, letters):
    font = ImageFont.truetype(path, size)
    ascent, descent = font.getmetrics()
    records, pixels = [], b""
    for code in sorted(letters):
        left, top, right, bottom = font.getbbox(chr(code))  # from the line's top left
        width, height = max(right - left, 0), max(bottom - top, 0)
        if width and height:
            image = Image.new("L", (width, height))
            ImageDraw.Draw(image).text((-left, -top), chr(code), fill=255, font=font)
            drawn = image.tobytes()
        else:
            width = height = 0
            drawn = b""
        records.append(struct.pack("<IIhhHHHH", code, len(pixels), left, top, width, height,
                                   round(font.getlength(chr(code))), 0))
        pixels += drawn
    return struct.pack("<4sHHI", b"NMF1", ascent + descent, ascent, len(records)) + b"".join(records) + pixels


here = Path(__file__).resolve().parent
fonts = here.parents[3] / "giraffa/fonts"
for name, (file, size, letters) in TABLES.items():
    data = table(str(fonts / file), size, letters)
    (here / f"{name}.font").write_bytes(data)
    print(name, len(data))
