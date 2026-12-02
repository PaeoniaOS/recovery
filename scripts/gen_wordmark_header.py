#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Generate core/include/rec_intro_wordmark_data.h from any local OpenType/TrueType font.

Computes exact 2D Euclidean Signed Distance Fields (144x160 per glyph, spread=360 UPM)
for "UniOHOS" (7 glyphs) and "Recovery" (8 glyphs), delta-encodes the cells, and
packs them into a deterministic raw LZ4 block compatible with rec_lz4_decompress_block().
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw
from fontTools.pens.recordingPen import RecordingPen
from fontTools.ttLib import TTFont

CELL_W = 144
CELL_H = 160
SPREAD_UPM = 360.0
Y0_UPM = -720.0
Y1_UPM = 700.0
BASELINE_Y_TD = 350.0  # Maps font y=0 (baseline) to +350 UPM top-down, cap ~700 to -350
OVERSAMPLE = 2

UNI_WORD = "UniOHOS"
REC_WORD = "Recovery"


def _sample_quad(p0, p1, p2, steps: int = 16):
    pts = []
    for k in range(1, steps + 1):
        t = k / steps
        mt = 1.0 - t
        pts.append((
            mt * mt * p0[0] + 2.0 * mt * t * p1[0] + t * t * p2[0],
            mt * mt * p0[1] + 2.0 * mt * t * p1[1] + t * t * p2[1],
        ))
    return pts


def _sample_cubic(p0, p1, p2, p3, steps: int = 20):
    pts = []
    for k in range(1, steps + 1):
        t = k / steps
        mt = 1.0 - t
        pts.append((
            mt**3 * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t**3 * p3[0],
            mt**3 * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t**3 * p3[1],
        ))
    return pts


def _edt_1d(f: np.ndarray) -> np.ndarray:
    """Exact 1D squared Euclidean distance transform (Felzenszwalb-Huttenlocher)."""
    n = f.shape[0]
    v = np.zeros(n, dtype=np.int32)
    z = np.empty(n + 1, dtype=np.float64)
    k = 0
    v[0] = 0
    z[0] = -1e30
    z[1] = 1e30
    for q in range(1, n):
        fq = f[q]
        while True:
            vk = v[k]
            s = ((fq + q * q) - (f[vk] + vk * vk)) / (2.0 * (q - vk))
            if s <= z[k]:
                k -= 1
            else:
                break
        k += 1
        v[k] = q
        z[k] = s
        z[k + 1] = 1e30
    out = np.empty(n, dtype=np.float64)
    k = 0
    for q in range(n):
        while z[k + 1] < q:
            k += 1
        d = q - v[k]
        out[q] = d * d + f[v[k]]
    return out


def _edt_2d(binary_mask: np.ndarray, scale_x: float, scale_y: float) -> np.ndarray:
    """Exact 2D Euclidean distance to True pixels in binary_mask (in UPM units)."""
    try:
        from scipy.ndimage import distance_transform_edt
        return distance_transform_edt(~binary_mask, sampling=(scale_y, scale_x))
    except Exception:
        pass
    h, w = binary_mask.shape
    inf = 1e18
    grid = np.where(binary_mask, 0.0, inf)
    tmp = np.empty_like(grid)
    sy2 = scale_y * scale_y
    sx2 = scale_x * scale_x
    for x in range(w):
        tmp[:, x] = _edt_1d(grid[:, x] / sy2) * sy2
    out = np.empty_like(grid)
    for y in range(h):
        out[y, :] = _edt_1d(tmp[y, :] / sx2) * sx2
    return np.sqrt(np.maximum(out, 0.0))


def _glyph_contours(font: TTFont, ch: str) -> tuple[list[list[tuple[float, float]]], float, float, float]:
    upm = float(font["head"].unitsPerEm)
    scale = 1000.0 / upm
    cmap = font.getBestCmap()
    gname = cmap[ord(ch)]
    gset = font.getGlyphSet()
    pen = RecordingPen()
    gset[gname].draw(pen)
    adv = float(font["hmtx"][gname][0]) * scale

    contours: list[list[tuple[float, float]]] = []
    cur: list[tuple[float, float]] = []
    pos = (0.0, 0.0)
    for op, args in pen.value:
        if op == "moveTo":
            if cur:
                contours.append(cur)
            pos = (args[0][0] * scale, args[0][1] * scale)
            cur = [pos]
        elif op == "lineTo":
            pos = (args[0][0] * scale, args[0][1] * scale)
            cur.append(pos)
        elif op == "qCurveTo":
            pts = [(a[0] * scale, a[1] * scale) for a in args]
            if len(pts) == 1:
                cur.append(pts[0])
                pos = pts[0]
            else:
                for i in range(len(pts) - 1):
                    ctrl = pts[i]
                    if i == len(pts) - 2:
                        end = pts[i + 1]
                    else:
                        nxt = pts[i + 1]
                        end = (0.5 * (ctrl[0] + nxt[0]), 0.5 * (ctrl[1] + nxt[1]))
                    cur.extend(_sample_quad(pos, ctrl, end))
                    pos = end
        elif op == "curveTo":
            pts = [(a[0] * scale, a[1] * scale) for a in args]
            cur.extend(_sample_cubic(pos, pts[0], pts[1], pts[2]))
            pos = pts[2]
        elif op in ("closePath", "endPath"):
            if cur:
                contours.append(cur)
                cur = []
    if cur:
        contours.append(cur)

    xs = [pt[0] for c in contours for pt in c]
    xmin = min(xs) if xs else 0.0
    xmax = max(xs) if xs else adv
    return contours, adv, xmin, xmax


def _raster_glyph_sdf(contours: list[list[tuple[float, float]]], x0_upm: float, x1_upm: float) -> bytes:
    w_hi = CELL_W * OVERSAMPLE
    h_hi = CELL_H * OVERSAMPLE
    span_x = x1_upm - x0_upm
    span_y = Y1_UPM - Y0_UPM

    # Even-odd winding via XOR of filled polygons handles outer contours and holes (O, e, o, R, etc.)
    acc = np.zeros((h_hi, w_hi), dtype=np.uint8)
    for c in contours:
        if len(c) < 3:
            continue
        poly = []
        for fx, fy in c:
            td_y = BASELINE_Y_TD - fy
            px = ((fx - x0_upm) / span_x) * (w_hi - 1)
            py = ((td_y - Y0_UPM) / span_y) * (h_hi - 1)
            poly.append((px, py))
        img = Image.new("L", (w_hi, h_hi), 0)
        ImageDraw.Draw(img).polygon(poly, fill=1)
        acc ^= np.asarray(img, dtype=np.uint8)

    inside = acc.astype(bool)
    step_x = span_x / float(w_hi - 1)
    step_y = span_y / float(h_hi - 1)
    dist_out = _edt_2d(inside, step_x, step_y)
    dist_in = _edt_2d(~inside, step_x, step_y)
    sd_hi = np.where(inside, -dist_in, dist_out)

    # Box-average 4x4 down to CELL_H x CELL_W
    sd_lo = sd_hi.reshape(CELL_H, OVERSAMPLE, CELL_W, OVERSAMPLE).mean(axis=(1, 3))
    enc = np.clip(np.rint((0.5 - sd_lo / (2.0 * SPREAD_UPM)) * 255.0), 0, 255).astype(np.uint8)
    return enc.tobytes()


def lz4_compress_block(src: bytes) -> bytes:
    """Deterministic raw LZ4 block compressor compatible with rec_lz4_decompress_block()."""
    n = len(src)
    if n == 0:
        return b""
    out = bytearray()
    anchor = 0
    pos = 0
    htab: dict[bytes, int] = {}
    limit = n - 12

    def emit_len(val: int) -> None:
        while val >= 255:
            out.append(255)
            val -= 255
        out.append(val)

    while pos < limit:
        key = src[pos:pos + 4]
        ref = htab.get(key, -1)
        htab[key] = pos
        if ref >= 0 and (pos - ref) <= 65535 and src[ref:ref + 4] == key:
            ml = 4
            max_ml = (n - 5) - pos
            while ml < max_ml and src[ref + ml] == src[pos + ml]:
                ml += 1
            lit_len = pos - anchor
            tok_lit = 15 if lit_len >= 15 else lit_len
            m_enc = ml - 4
            tok_m = 15 if m_enc >= 15 else m_enc
            out.append((tok_lit << 4) | tok_m)
            if lit_len >= 15:
                emit_len(lit_len - 15)
            out.extend(src[anchor:pos])
            off = pos - ref
            out.append(off & 0xFF)
            out.append((off >> 8) & 0xFF)
            if m_enc >= 15:
                emit_len(m_enc - 15)
            pos += ml
            anchor = pos
        else:
            pos += 1

    lit_len = n - anchor
    tok_lit = 15 if lit_len >= 15 else lit_len
    out.append(tok_lit << 4)
    if lit_len >= 15:
        emit_len(lit_len - 15)
    out.extend(src[anchor:n])
    return bytes(out)


def generate_wordmark_header(font_path: Path, out_header: Path, font_credit: str) -> dict[str, int]:
    font = TTFont(str(font_path))
    unique_chars: list[str] = []
    for ch in UNI_WORD + REC_WORD:
        if ch not in unique_chars:
            unique_chars.append(ch)
    char_to_idx = {ch: idx for idx, ch in enumerate(unique_chars)}

    glyph_info: dict[str, tuple[float, float, float]] = {}
    raw_cells = bytearray()
    for ch in unique_chars:
        contours, adv, xmin, xmax = _glyph_contours(font, ch)
        x0 = round(min(-320.0, xmin - SPREAD_UPM), 1)
        x1 = round(max(adv + 320.0, xmax + SPREAD_UPM), 1)
        glyph_info[ch] = (adv, x0, x1)
        raw_cells.extend(_raster_glyph_sdf(contours, x0, x1))

    def layout_word(word: str, tracking: float) -> list[tuple[float, float, float, float, float, int]]:
        total = sum(glyph_info[c][0] for c in word) + tracking * (len(word) - 1)
        cur = -0.5 * total
        rows = []
        for c in word:
            adv, x0, x1 = glyph_info[c]
            rows.append((cur, x0, Y0_UPM, x1, Y1_UPM, char_to_idx[c]))
            cur += adv + tracking
        return rows

    uni_rows = layout_word(UNI_WORD, 42.0)
    rec_rows = layout_word(REC_WORD, 34.0)

    # Delta encode raw_cells and compress as raw LZ4 block
    delta = bytearray(len(raw_cells))
    prev = 0
    for i, b in enumerate(raw_cells):
        delta[i] = (b - prev) & 0xFF
        prev = b
    lz4_blob = lz4_compress_block(bytes(delta))

    lines = [
        "/* SPDX-License-Identifier: Apache-2.0",
        " * rec_intro_wordmark_data.h - Precomputed signed-distance scalar fields",
        f" * ({CELL_W}x{CELL_H} per glyph, spread={int(SPREAD_UPM)} UPM, delta+LZ4 raw block lossless) for",
        ' * entrance wordmarks "UniOHOS" (7 glyphs) and "Recovery" (8 glyphs).',
        f" * Generated reproducibly from {font_credit} via scripts/gen_wordmark_header.py.",
        " * Zero binary font tables included.",
        " */",
        "#ifndef UNIOHOS_REC_INTRO_WORDMARK_DATA_H",
        "#define UNIOHOS_REC_INTRO_WORDMARK_DATA_H",
        "",
        "#include <stdint.h>",
        "",
        f"#define REC_WM_CELL_W          {CELL_W}",
        f"#define REC_WM_CELL_H          {CELL_H}",
        "#define REC_WM_CELL_BYTES      (REC_WM_CELL_W * REC_WM_CELL_H)",
        f"#define REC_WM_UNIQUE_CELLS    {len(unique_chars)}",
        "#define REC_WM_TOTAL_RAW_BYTES (REC_WM_UNIQUE_CELLS * REC_WM_CELL_BYTES)",
        f"#define REC_WM_SPREAD_UPM      {SPREAD_UPM:.1f}f",
        "",
        "typedef struct {",
        "    float base_x_upm;",
        "    float x0_upm;",
        "    float y0_upm;",
        "    float x1_upm;",
        "    float y1_upm;",
        "    uint8_t cell_idx;",
        "} rec_wm_glyph_t;",
        "",
        f"static const rec_wm_glyph_t kRecWmUniGlyphs[{len(uni_rows)}] = {{",
    ]
    for bx, x0, y0, x1, y1, ci in uni_rows:
        lines.append(f"    {{ {bx:.4f}f, {x0:.1f}f, {y0:.1f}f, {x1:.1f}f, {y1:.1f}f, {ci}U }},")
    lines.append("};")
    lines.append("")
    lines.append(f"static const rec_wm_glyph_t kRecWmRecGlyphs[{len(rec_rows)}] = {{")
    for bx, x0, y0, x1, y1, ci in rec_rows:
        lines.append(f"    {{ {bx:.4f}f, {x0:.1f}f, {y0:.1f}f, {x1:.1f}f, {y1:.1f}f, {ci}U }},")
    lines.append("};")
    lines.append("")
    lines.append(f"static const uint8_t kRecWmDeltaLz4[{len(lz4_blob)}] = {{")
    for off in range(0, len(lz4_blob), 16):
        chunk = lz4_blob[off:off + 16]
        lines.append("    " + ",".join(f"0x{b:02X}" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append("#endif /* UNIOHOS_REC_INTRO_WORDMARK_DATA_H */")
    lines.append("")

    out_header.parent.mkdir(parents=True, exist_ok=True)
    out_header.write_text("\n".join(lines), encoding="utf-8")
    return {"unique_cells": len(unique_chars), "raw_bytes": len(raw_cells), "lz4_bytes": len(lz4_blob)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate rec_intro_wordmark_data.h from a local font")
    ap.add_argument("--font", type=Path, required=True, help="Local TrueType/OpenType font path")
    ap.add_argument("--out", type=Path, required=True, help="Output C header path")
    ap.add_argument("--credit", default="an open-source TrueType font", help="License/font attribution string")
    args = ap.parse_args()
    meta = generate_wordmark_header(args.font, args.out, args.credit)
    print(f"WORDMARK_SDF_GENERATED cells={meta['unique_cells']} raw={meta['raw_bytes']} lz4={meta['lz4_bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
