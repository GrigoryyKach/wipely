#!/usr/bin/env python3
"""Cuts the official Lucide icon font (npm package `lucide-static`, pinned version 1.88.0) down to the glyphs
listed in src/lucide.rs, the one icon list shared by every NIMVORO egui tool.

Usage:  python tools/subset_lucide.py <folder with lucide.ttf and codepoints.json from lucide-static/font>
Writes assets/fonts/lucide.ttf. Every `Variant = 0xCODE, "name";` line of src/lucide.rs is checked against
codepoints.json (the name must exist and own that code point), so the Rust list and the font cannot drift.
"""
import json, os, re, sys
from fontTools.ttLib import TTFont
from fontTools import subset

here = os.path.dirname(os.path.abspath(__file__))
src = sys.argv[1]
rs = open(os.path.join(here, "..", "src", "lucide.rs"), encoding="utf-8").read()
entries = re.findall(r'^\s+([A-Za-z0-9]+) = 0x([0-9A-Fa-f]+), "([a-z0-9-]+)";\s*$', rs, re.M)
if not entries:
    sys.exit("no icon lines found in src/lucide.rs")
cp = json.load(open(os.path.join(src, "codepoints.json")))
for variant, code, name in entries:
    if name not in cp:
        sys.exit(f"{name}: not in lucide-static")
    if cp[name] != int(code, 16):
        sys.exit(f"{name}: src/lucide.rs says 0x{int(code, 16):X}, lucide-static says 0x{cp[name]:X}")
    want = "".join(part.capitalize() for part in name.split("-"))
    if want != variant:
        sys.exit(f"{name}: the variant should be called {want}, not {variant}")
if len({n for _, _, n in entries}) != len(entries):
    sys.exit("duplicate icon in src/lucide.rs")

f = TTFont(os.path.join(src, "lucide.ttf"), lazy=True)
for t in ("GSUB", "GPOS", "GDEF", "kern"):
    if t in f:
        del f[t]
tmp = os.path.join(src, "stripped.ttf")
f.save(tmp)
opts = subset.Options()
opts.hinting = False
opts.layout_features = []
opts.notdef_outline = True
opts.name_IDs = [1, 2, 3, 4, 6]
ft = TTFont(tmp)
s = subset.Subsetter(opts)
s.populate(unicodes=[int(code, 16) for _, code, _ in entries])
s.subset(ft)
# The left side bearing in hmtx must equal the outline's xMin, or renderers shift every glyph to the left.
glyf = ft["glyf"]
for g in ft.getGlyphOrder():
    adv, _ = ft["hmtx"][g]
    gl = glyf[g]
    gl.recalcBounds(glyf)
    ft["hmtx"][g] = (adv, getattr(gl, "xMin", 0))
out = os.path.join(here, "..", "assets", "fonts", "lucide.ttf")
ft.save(out)
os.remove(tmp)
print(f"{len(entries)} icons -> {os.path.normpath(out)} ({os.path.getsize(out)} bytes)")
