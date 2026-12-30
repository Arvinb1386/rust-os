#!/usr/bin/env python3
"""Generates the extended Persian/Arabic bitmap glyphs embedded in src/font.rs.

The kernel font is a fixed 9x18 alpha bitmap cell (4x supersampled, matching the
existing ASCII glyphs). This script rasterises every Arabic Presentation Forms-B
shape that `src/text_bidi.rs` can emit, plus Persian/Arabic digits and punctuation,
from Tahoma into the same 9x18 cell, and rewrites the generated table between the
`BEGIN/END GENERATED ARABIC GLYPHS` markers in src/font.rs.

Run from the repository root:

    python scripts/gen_arabic_font.py

The generated bitmaps are committed, so the kernel needs no runtime font loading.
Only running this generator requires Pillow and a system Arabic font.
"""

from __future__ import annotations

import math
import re
import sys
from pathlib import Path

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:  # pragma: no cover
    sys.exit("gen_arabic_font: Pillow is required (pip install pillow)")

ROOT = Path(__file__).resolve().parent.parent
FONT_RS = ROOT / "src" / "font.rs"

CW, CH = 9, 18
SS = 4
BASELINE = 14
FONT_SIZE = 14 * SS

FONT_CANDIDATES = [
    r"C:\Windows\Fonts\tahoma.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    r"C:\Windows\Fonts\segoeui.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
]

# (isolated, final, initial, medial) — must match src/text_bidi.rs::forms().
FORMS = {
    "ا": ("\uFE8D", "\uFE8E", "\uFE8D", "\uFE8E"),
    "آ": ("\uFE81", "\uFE82", "\uFE81", "\uFE82"),
    "أ": ("\uFE83", "\uFE84", "\uFE83", "\uFE84"),
    "إ": ("\uFE87", "\uFE88", "\uFE87", "\uFE88"),
    "ب": ("\uFE8F", "\uFE90", "\uFE91", "\uFE92"),
    "پ": ("\uFB56", "\uFB57", "\uFB58", "\uFB59"),
    "ت": ("\uFE95", "\uFE96", "\uFE97", "\uFE98"),
    "ث": ("\uFE99", "\uFE9A", "\uFE9B", "\uFE9C"),
    "ج": ("\uFE9D", "\uFE9E", "\uFE9F", "\uFEA0"),
    "چ": ("\uFB7A", "\uFB7B", "\uFB7C", "\uFB7D"),
    "ح": ("\uFEA1", "\uFEA2", "\uFEA3", "\uFEA4"),
    "خ": ("\uFEA5", "\uFEA6", "\uFEA7", "\uFEA8"),
    "د": ("\uFEA9", "\uFEAA", "\uFEA9", "\uFEAA"),
    "ذ": ("\uFEAB", "\uFEAC", "\uFEAB", "\uFEAC"),
    "ر": ("\uFEAD", "\uFEAE", "\uFEAD", "\uFEAE"),
    "ز": ("\uFEAF", "\uFEB0", "\uFEAF", "\uFEB0"),
    "ژ": ("\uFB8A", "\uFB8B", "\uFB8A", "\uFB8B"),
    "س": ("\uFEB1", "\uFEB2", "\uFEB3", "\uFEB4"),
    "ش": ("\uFEB5", "\uFEB6", "\uFEB7", "\uFEB8"),
    "ص": ("\uFEB9", "\uFEBA", "\uFEBB", "\uFEBC"),
    "ض": ("\uFEBD", "\uFEBE", "\uFEBF", "\uFEC0"),
    "ط": ("\uFEC1", "\uFEC2", "\uFEC3", "\uFEC4"),
    "ظ": ("\uFEC5", "\uFEC6", "\uFEC7", "\uFEC8"),
    "ع": ("\uFEC9", "\uFECA", "\uFECB", "\uFECC"),
    "غ": ("\uFECD", "\uFECE", "\uFECF", "\uFED0"),
    "ف": ("\uFED1", "\uFED2", "\uFED3", "\uFED4"),
    "ق": ("\uFED5", "\uFED6", "\uFED7", "\uFED8"),
    "ک": ("\uFB8E", "\uFB8F", "\uFB90", "\uFB91"),
    "ك": ("\uFB8E", "\uFB8F", "\uFB90", "\uFB91"),
    "گ": ("\uFB92", "\uFB93", "\uFB94", "\uFB95"),
    "ل": ("\uFEDD", "\uFEDE", "\uFEDF", "\uFEE0"),
    "م": ("\uFEE1", "\uFEE2", "\uFEE3", "\uFEE4"),
    "ن": ("\uFEE5", "\uFEE6", "\uFEE7", "\uFEE8"),
    "و": ("\uFEED", "\uFEEE", "\uFEED", "\uFEEE"),
    "ه": ("\uFEE9", "\uFEEA", "\uFEEB", "\uFEEC"),
    "ی": ("\uFBFC", "\uFBFD", "\uFBFE", "\uFBFF"),
    "ي": ("\uFEF1", "\uFEF2", "\uFEF3", "\uFEF4"),
    "ى": ("\uFEEF", "\uFEF0", "\uFEEF", "\uFEF0"),
    "ة": ("\uFE93", "\uFE94", "\uFE93", "\uFE94"),
    "ئ": ("\uFE89", "\uFE8A", "\uFE8B", "\uFE8C"),
    "ؤ": ("\uFE85", "\uFE86", "\uFE85", "\uFE86"),
    "ء": ("\uFE80", "\uFE80", "\uFE80", "\uFE80"),
}

# lam-alef ligatures: (isolated, final)
LIGATURES = [
    ("\uFEF5", "\uFEF6"),
    ("\uFEF7", "\uFEF8"),
    ("\uFEF9", "\uFEFA"),
    ("\uFEFB", "\uFEFC"),
]

# Non-joining glyphs rendered directly (Persian + Arabic-Indic digits, punctuation).
DIRECT = [chr(c) for c in range(0x06F0, 0x06FA)]  # ۰..۹
DIRECT += [chr(c) for c in range(0x0660, 0x066A)]  # ٠..٩
DIRECT += ["\u060C", "\u061B", "\u061F", "\u066A", "\u066B", "\u066C"]


def find_font() -> str:
    for path in FONT_CANDIDATES:
        if Path(path).is_file():
            return path
    sys.exit("gen_arabic_font: no Arabic-capable TrueType font found")


def render_glyph(font: ImageFont.FreeTypeFont, cp: str, kind: str) -> list[list[int]]:
    canvas = Image.new("L", (200, 160), 0)
    draw = ImageDraw.Draw(canvas)
    draw.text((80, 110), cp, fill=255, font=font, anchor="ls")
    bbox = canvas.getbbox()
    if not bbox:
        return [[0] * CW for _ in range(CH)]
    crop = canvas.crop(bbox)
    w, h = crop.size
    top_rel = bbox[1] - 110  # relative to baseline (negative = above baseline)

    maxw = CW * SS
    if w > maxw:
        scale = maxw / w
        new_w = maxw
        new_h = max(1, int(round(h * scale)))
        crop = crop.resize((new_w, new_h), Image.LANCZOS)
        top_rel = int(round(top_rel * scale))
        w, h = crop.size

    if kind == "iso":
        x = (maxw - w) // 2
    elif kind == "fin":
        x = maxw - w
    elif kind == "ini":
        x = 0
    else:  # medial
        x = (maxw - w) // 2

    cell = Image.new("L", (CW * SS, CH * SS), 0)
    y = BASELINE * SS + top_rel
    cell.paste(crop, (x, y))

    # Draw thin baseline connectors to the joining cell edge so the fixed-width
    # cells join into one continuous stroke.
    pen = ImageDraw.Draw(cell)
    base_y = BASELINE * SS
    if kind in ("fin", "med") and x + w < maxw:
        pen.rectangle([x + w - 2, base_y - 5, maxw, base_y - 1], fill=210)
    if kind in ("ini", "med") and x > 0:
        pen.rectangle([0, base_y - 5, x + 1, base_y - 1], fill=210)

    small = cell.resize((CW, CH), Image.LANCZOS)
    return [[small.getpixel((x, y)) for x in range(CW)] for y in range(CH)]


def build_glyphs() -> list[tuple[int, list[list[int]], str]]:
    font = ImageFont.truetype(find_font(), FONT_SIZE)
    kinds: dict[str, str] = {}
    for forms in FORMS.values():
        for cp, kind in zip(forms, ("iso", "fin", "ini", "med")):
            kinds.setdefault(cp, kind)
    for iso, fin in LIGATURES:
        kinds[iso] = "iso"
        kinds[fin] = "fin"
    for ch in DIRECT:
        if ch not in kinds:
            kinds[ch] = "iso"

    out = []
    for cp in sorted(kinds, key=ord):
        out.append((ord(cp), render_glyph(font, cp, kinds[cp]), cp))
    return out


def format_table(glyphs: list[tuple[int, list[list[int]], str]]) -> str:
    lines = [
        "// BEGIN GENERATED ARABIC GLYPHS (scripts/gen_arabic_font.py -- do not edit by hand)",
        f"pub const EXTENDED_GLYPHS: [(char, [u8; GLYPH_WIDTH * GLYPH_HEIGHT]); {len(glyphs)}] = [",
    ]
    for code, rows, cp in glyphs:
        lines.append(f"    // U+{code:04X} {cp}")
        lines.append("    (")
        lines.append(f"        '\\u{{{code:X}}}',")
        lines.append("        [")
        for row in rows:
            lines.append("            " + ", ".join(f"{v:3d}" for v in row) + ",")
        lines.append("        ],")
        lines.append("    ),")
    lines.append("];")
    lines.append("// END GENERATED ARABIC GLYPHS")
    return "\n".join(lines)


def main() -> int:
    glyphs = build_glyphs()
    table = format_table(glyphs)
    raw = FONT_RS.read_bytes()
    newline = b"\r\n" if b"\r\n" in raw else b"\n"
    text = raw.decode("utf-8-sig").replace("\r\n", "\n")
    begin = "// BEGIN GENERATED ARABIC GLYPHS"
    end = "// END GENERATED ARABIC GLYPHS"
    if begin in text and end in text:
        a = text.index(begin)
        b = text.index(end) + len(end)
        text = text[:a] + table + text[b:]
    else:
        marker = "pub fn has_glyph"
        if marker not in text:
            marker = "pub fn glyph"
        if marker not in text:
            sys.exit("gen_arabic_font: insertion point not found in src/font.rs")
        idx = text.index(marker)
        text = text[:idx] + table + "\n\n" + text[idx:]
    if newline == b"\r\n":
        text = text.replace("\n", "\r\n")
    FONT_RS.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
    print(f"gen_arabic_font: wrote {len(glyphs)} glyphs ({len(glyphs) * CW * CH} bytes) into {FONT_RS.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
