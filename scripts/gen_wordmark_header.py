#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Reproducibly rebuild core/include/paeonia_recovery_sdf_data.h wordmark SDF atlas
from any local SIL OFL 1.1 / open-source TrueType/OpenType font (zero binary fonts
and zero third-party C lz4 dependency required).

Preserves the pure-geometry 3-channel peony SDF (kPaeoniaIconSdfLz4) verbatim from
--base-header and recomputes exact 2D Euclidean SDF cells for "PaeoniaOS" (8 unique)
and "Recovery" (7 unique), delta-encoding and compressing them into a raw LZ4 block
100% compatible with core/src/rec_lz4.c.
"""
from __future__ import annotations

import argparse
import math
import re
from pathlib import Path

import numpy as np
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont

TOKENS_RE = re.compile(r"[MmLlHhVvCcQqZz]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")

MAIN_WORD = "PaeoniaOS"
SUB_WORD = "Recovery"
WM_SPREAD_UPM = 280.0
P_CELL_W, P_CELL_H, P_PAD_UPM = 144, 160, 128.0
R_CELL_W, R_CELL_H, R_PAD_UPM = 112, 128, 192.0
P_BASE_TY = 286.500
# R-B1 screen-space ink targets (1440x3200 framebuffer; icon ends at x=434, gap=52 -> x=487)
PAEONIA_CANVAS_OX = 40.0
PAEONIA_CANVAS_OY = 1260.0
PAEONIA_S_LOCK = 0.78000
PAEONIA_TX_LOCK = 82.892
PAEONIA_TY_LOCK = 168.400 - 30.000
PAEONIA_REC_TX0 = 442.463
PAEONIA_REC_BASE_Y = 431.790
TARGET_P_SCR_X0 = 487.400
TARGET_P_SCR_X1 = 1242.600
TARGET_R_SCR_X0 = 487.400
TARGET_GAP_PX = 24.500
R_SCALE = 0.060000
R_TRACKING = 3.500


def _parse_svg_path_to_cubics(d: str):
    if not d:
        return []
    toks = TOKENS_RE.findall(d)
    subs = []
    cur_sub = []
    i = 0
    cmd = ""
    cx = cy = sx = sy = 0.0
    while i < len(toks):
        if len(toks[i]) == 1 and toks[i].isalpha():
            cmd = toks[i]
            i += 1
        elif not cmd:
            raise ValueError(f"Unexpected token before SVG path command: {toks[i]}")
        if cmd in ("M", "m"):
            if cur_sub:
                subs.append(cur_sub)
                cur_sub = []
            x = float(toks[i]); y = float(toks[i + 1]); i += 2
            if cmd == "m":
                x += cx; y += cy
            cx = sx = x; cy = sy = y
            cmd = "L" if cmd == "M" else "l"
        elif cmd in ("L", "l"):
            x = float(toks[i]); y = float(toks[i + 1]); i += 2
            if cmd == "l":
                x += cx; y += cy
            cur_sub.append((
                cx, cy,
                cx + (x - cx) / 3.0, cy + (y - cy) / 3.0,
                cx + 2.0 * (x - cx) / 3.0, cy + 2.0 * (y - cy) / 3.0,
                x, y,
            ))
            cx, cy = x, y
        elif cmd in ("H", "h"):
            x = float(toks[i]); i += 1
            if cmd == "h":
                x += cx
            cur_sub.append((cx, cy, cx + (x - cx) / 3.0, cy, cx + 2.0 * (x - cx) / 3.0, cy, x, cy))
            cx = x
        elif cmd in ("V", "v"):
            y = float(toks[i]); i += 1
            if cmd == "v":
                y += cy
            cur_sub.append((cx, cy, cx, cy + (y - cy) / 3.0, cx, cy + 2.0 * (y - cy) / 3.0, cx, y))
            cy = y
        elif cmd in ("C", "c"):
            x1, y1, x2, y2, x3, y3 = map(float, toks[i:i + 6]); i += 6
            if cmd == "c":
                x1 += cx; y1 += cy; x2 += cx; y2 += cy; x3 += cx; y3 += cy
            cur_sub.append((cx, cy, x1, y1, x2, y2, x3, y3))
            cx, cy = x3, y3
        elif cmd in ("Q", "q"):
            qx, qy, x, y = map(float, toks[i:i + 4]); i += 4
            if cmd == "q":
                qx += cx; qy += cy; x += cx; y += cy
            cur_sub.append((
                cx, cy,
                cx + (2.0 / 3.0) * (qx - cx), cy + (2.0 / 3.0) * (qy - cy),
                x + (2.0 / 3.0) * (qx - x), y + (2.0 / 3.0) * (qy - y),
                x, y,
            ))
            cx, cy = x, y
        elif cmd in ("Z", "z"):
            if math.hypot(cx - sx, cy - sy) > 1e-4:
                cur_sub.append((
                    cx, cy,
                    cx + (sx - cx) / 3.0, cy + (sy - cy) / 3.0,
                    cx + 2.0 * (sx - cx) / 3.0, cy + 2.0 * (sy - cy) / 3.0,
                    sx, sy,
                ))
            cx, cy = sx, sy
            if cur_sub:
                subs.append(cur_sub)
                cur_sub = []
            cmd = ""
        else:
            raise ValueError(f"Unsupported SVG path command: {cmd}")
    if cur_sub:
        if math.hypot(cx - sx, cy - sy) > 1e-4:
            cur_sub.append((
                cx, cy,
                cx + (sx - cx) / 3.0, cy + (sy - cy) / 3.0,
                cx + 2.0 * (sx - cx) / 3.0, cy + 2.0 * (sy - cy) / 3.0,
                sx, sy,
            ))
        subs.append(cur_sub)
    return subs


def _flatten_cubic(x0, y0, x1, y1, x2, y2, x3, y3, tol2, out, depth=0):
    dx = x3 - x0
    dy = y3 - y0
    l2 = dx * dx + dy * dy
    if l2 < 1e-10:
        max_d2 = max((x1 - x0) ** 2 + (y1 - y0) ** 2, (x2 - x0) ** 2 + (y2 - y0) ** 2)
    else:
        c1 = (x1 - x0) * dy - (y1 - y0) * dx
        c2 = (x2 - x0) * dy - (y2 - y0) * dx
        max_d2 = max(c1 * c1, c2 * c2) / l2
    if max_d2 <= tol2 or depth >= 10:
        if l2 > 1e-10:
            out.append((x0, y0, x3, y3))
        return
    m01x, m01y = 0.5 * (x0 + x1), 0.5 * (y0 + y1)
    m12x, m12y = 0.5 * (x1 + x2), 0.5 * (y1 + y2)
    m23x, m23y = 0.5 * (x2 + x3), 0.5 * (y2 + y3)
    m012x, m012y = 0.5 * (m01x + m12x), 0.5 * (m01y + m12y)
    m123x, m123y = 0.5 * (m12x + m23x), 0.5 * (m12y + m23y)
    mx, my = 0.5 * (m012x + m123x), 0.5 * (m012y + m123y)
    _flatten_cubic(x0, y0, m01x, m01y, m012x, m012y, mx, my, tol2, out, depth + 1)
    _flatten_cubic(mx, my, m123x, m123y, m23x, m23y, x3, y3, tol2, out, depth + 1)


def _compute_exact_sdf(subs, x0, y0, x1, y1, w, h, spread, flat_tol=0.5):
    segs = []
    tol2 = flat_tol * flat_tol
    for sub in subs:
        for cub in sub:
            _flatten_cubic(*cub, tol2, segs)
    if not segs:
        return np.zeros((h, w), dtype=np.uint8)
    segs_arr = np.asarray(segs, dtype=np.float64)
    xs = x0 + (np.arange(w, dtype=np.float64) + 0.5) * ((x1 - x0) / w)
    ys = y0 + (np.arange(h, dtype=np.float64) + 0.5) * ((y1 - y0) / h)
    ax, ay, bx, by = segs_arr[:, 0], segs_arr[:, 1], segs_arr[:, 2], segs_arr[:, 3]
    abx, aby = bx - ax, by - ay
    inv_len2 = 1.0 / np.maximum(abx * abx + aby * aby, 1e-18)
    out = np.empty((h, w), dtype=np.uint8)
    for r in range(h):
        py = ys[r]
        px = xs[:, None]
        pax, pay = px - ax[None, :], py - ay[None, :]
        t = np.clip((pax * abx[None, :] + pay * aby[None, :]) * inv_len2[None, :], 0.0, 1.0)
        dx, dy = pax - t * abx[None, :], pay - t * aby[None, :]
        dist = np.sqrt(np.min(dx * dx + dy * dy, axis=1))
        cond_up = (ay <= py) & (by > py)
        cond_dn = (ay > py) & (by <= py)
        mask = cond_up | cond_dn
        if np.any(mask):
            m_ay, m_by, m_ax, m_abx = ay[mask], by[mask], ax[mask], abx[mask]
            m_dir = np.where(cond_up[mask], 1, -1)
            x_int = m_ax + (py - m_ay) * (m_abx / (m_by - m_ay))
            inside = np.sum((x_int[None, :] > px) * m_dir[None, :], axis=1) != 0
        else:
            inside = np.zeros(w, dtype=bool)
        sd = np.where(inside, -dist, dist)
        out[r, :] = np.clip(np.rint((0.5 - sd / (2.0 * spread)) * 255.0), 0.0, 255.0).astype(np.uint8)
    return out


def _delta_encode_u8(data: bytes) -> bytes:
    arr = np.frombuffer(data, dtype=np.uint8)
    out = np.empty_like(arr)
    out[0] = arr[0]
    out[1:] = (arr[1:] - arr[:-1]) & 0xFF
    return out.tobytes()


def lz4_compress_block(src: bytes) -> bytes:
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
            m_enc = ml - 4
            out.append(((15 if lit_len >= 15 else lit_len) << 4) | (15 if m_enc >= 15 else m_enc))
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
    out.append((15 if lit_len >= 15 else lit_len) << 4)
    if lit_len >= 15:
        emit_len(lit_len - 15)
    out.extend(src[anchor:n])
    return bytes(out)


def _format_c_byte_array(name: str, data: bytes, cols: int = 16) -> str:
    lines = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), cols):
        chunk = ",".join(f"0x{b:02X}" for b in data[i:i + cols])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def _extract_icon_sdf_block(base_header_text: str) -> str:
    m = re.search(r"static const uint8_t kPaeoniaIconSdfLz4\[\d+\] = \{.*?\};", base_header_text, re.S)
    if not m:
        raise ValueError("Missing pure-geometry kPaeoniaIconSdfLz4 block in base header")
    return m.group(0)


def generate_paeonia_recovery_sdf_header(
    base_header_path: Path,
    font_main_path: Path,
    font_sub_path: Path,
    out_header: Path,
    font_credit: str,
) -> dict[str, int]:
    base_txt = base_header_path.read_text(encoding="utf-8")
    icon_block = _extract_icon_sdf_block(base_txt)

    f_main = TTFont(str(font_main_path))
    f_sub = TTFont(str(font_sub_path))
    scale_m = 1000.0 / float(f_main["head"].unitsPerEm)
    scale_s = 1000.0 / float(f_sub["head"].unitsPerEm)
    gs_m, cmap_m, hmtx_m = f_main.getGlyphSet(), f_main.getBestCmap(), f_main["hmtx"]
    gs_s, cmap_s, hmtx_s = f_sub.getGlyphSet(), f_sub.getBestCmap(), f_sub["hmtx"]

    atlas_parts: list[bytes] = []
    cell_specs: list[tuple[int, int, int, float, float, float, float]] = []
    offset = 0

    def add_glyph_cell(gs, cmap, ch: str, upm_scale: float, cw: int, ch_px: int, pad_upm: float) -> tuple[int, tuple[float, float, float, float]]:
        nonlocal offset
        cp = ord(ch)
        if cp not in cmap:
            raise ValueError(f"Font missing required glyph {ch!r} (U+{cp:04X})")
        gname = cmap[cp]
        bp = BoundsPen(gs)
        gs[gname].draw(bp)
        if not bp.bounds:
            raise ValueError(f"Font glyph {ch!r} has empty outline bounds")
        bx0, by0, bx1, by1 = [v * upm_scale for v in bp.bounds]
        ux0, uy0, ux1, uy1 = bx0 - pad_upm, by0 - pad_upm, bx1 + pad_upm, by1 + pad_upm
        pen = SVGPathPen(gs)
        gs[gname].draw(pen)
        raw_cubs = _parse_svg_path_to_cubics(pen.getCommands())
        scaled_cubs = [[tuple(c * upm_scale for c in cub) for cub in sub] for sub in raw_cubs]
        sdf = _compute_exact_sdf(scaled_cubs, ux0, uy0, ux1, uy1, cw, ch_px, WM_SPREAD_UPM, 0.5)
        raw_cell = sdf.tobytes()
        idx = len(cell_specs)
        cell_specs.append((offset, cw, ch_px, ux0, uy0, ux1, uy1))
        atlas_parts.append(raw_cell)
        offset += len(raw_cell)
        return idx, (bx0, by0, bx1, by1)

    p_char_to_cell: dict[str, tuple[int, tuple[float, float, float, float]]] = {}
    for ch in MAIN_WORD:
        if ch not in p_char_to_cell:
            p_char_to_cell[ch] = add_glyph_cell(gs_m, cmap_m, ch, scale_m, P_CELL_W, P_CELL_H, P_PAD_UPM)

    r_char_to_cell: dict[str, tuple[int, tuple[float, float, float, float]]] = {}
    for ch in SUB_WORD:
        if ch not in r_char_to_cell:
            r_char_to_cell[ch] = add_glyph_cell(gs_s, cmap_s, ch, scale_s, R_CELL_W, R_CELL_H, R_PAD_UPM)

    # Auto-fit any OFL font's exact ink metrics to the R-B1 1440x3200 lockup box (with vertical safety clamp)
    MAX_P_LOCK_INK_H = 220.0
    m_x = 0.0
    m_min_x = 1e9
    m_max_x = -1e9
    m_min_y = 1e9
    m_max_y = -1e9
    for ch in MAIN_WORD:
        _ci, (bx0, by0, bx1, by1) = p_char_to_cell[ch]
        m_min_x = min(m_min_x, m_x + bx0)
        m_max_x = max(m_max_x, m_x + bx1)
        m_min_y = min(m_min_y, by0)
        m_max_y = max(m_max_y, by1)
        m_x += float(hmtx_m[cmap_m[ord(ch)]][0]) * scale_m
    p_scale_x = (TARGET_P_SCR_X1 - TARGET_P_SCR_X0) / (PAEONIA_S_LOCK * max(m_max_x - m_min_x, 1e-6))
    p_scale_y = MAX_P_LOCK_INK_H / max(m_max_y - m_min_y, 1e-6)
    p_scale = min(p_scale_x, p_scale_y)
    fitted_pw_scr = (m_max_x - m_min_x) * p_scale * PAEONIA_S_LOCK
    target_px0_scr = TARGET_P_SCR_X0 + 0.5 * ((TARGET_P_SCR_X1 - TARGET_P_SCR_X0) - fitted_pw_scr)
    p_base_tx0 = (target_px0_scr - (PAEONIA_CANVAS_OX + PAEONIA_TX_LOCK)) / PAEONIA_S_LOCK - m_min_x * p_scale
    p_scr_y1 = PAEONIA_CANVAS_OY + PAEONIA_TY_LOCK + PAEONIA_S_LOCK * (P_BASE_TY - m_min_y * p_scale)

    p_lines: list[str] = []
    cur_x = p_base_tx0
    for ch in MAIN_WORD:
        ci, (bx0, by0, bx1, by1) = p_char_to_cell[ch]
        cx = cur_x + 0.5 * (bx0 + bx1) * p_scale
        cy = P_BASE_TY - 0.5 * (by0 + by1) * p_scale
        p_lines.append(f"    {{ {cur_x:8.3f}f, {P_BASE_TY:7.3f}f, {p_scale:.6f}f, {cx:8.3f}f, {cy:7.3f}f, {ci:2d}U }},")
        cur_x += float(hmtx_m[cmap_m[ord(ch)]][0]) * scale_m * p_scale

    r_min_y = min(r_char_to_cell[ch][1][1] for ch in SUB_WORD)
    r_max_y = max(r_char_to_cell[ch][1][3] for ch in SUB_WORD)
    r_min_x0 = 1e9
    r_max_x0 = -1e9
    adv_r0 = 0.0
    for ch in SUB_WORD:
        _ci, (bx0, _by0, bx1, _by1) = r_char_to_cell[ch]
        r_min_x0 = min(r_min_x0, adv_r0 + bx0 * R_SCALE)
        r_max_x0 = max(r_max_x0, adv_r0 + bx1 * R_SCALE)
        adv_r0 += float(hmtx_s[cmap_s[ord(ch)]][0]) * scale_s * R_SCALE + R_TRACKING
    r_width0 = max(r_max_x0 - r_min_x0, 1e-6)
    max_r_width = TARGET_P_SCR_X1 - TARGET_R_SCR_X0
    fit_ratio = min(1.0, max_r_width / r_width0)
    r_scale_eff = R_SCALE * fit_ratio
    r_tracking_eff = R_TRACKING * fit_ratio
    r_min_x_eff = r_min_x0 * fit_ratio
    r_max_x_eff = r_max_x0 * fit_ratio
    r_base_tx0 = (TARGET_R_SCR_X0 - (PAEONIA_CANVAS_OX + PAEONIA_REC_TX0)) - r_min_x_eff
    if PAEONIA_CANVAS_OX + PAEONIA_REC_TX0 + r_base_tx0 + r_max_x_eff > TARGET_P_SCR_X1 + 1e-3:
        raise ValueError("Recovery subtitle exceeds R-B1 lockup right boundary")
    r_scr_y0_base = PAEONIA_CANVAS_OY + PAEONIA_REC_BASE_Y - r_max_y * r_scale_eff
    r_base_ty = (p_scr_y1 + TARGET_GAP_PX) - r_scr_y0_base
    if (PAEONIA_CANVAS_OY + PAEONIA_REC_BASE_Y + r_base_ty - r_min_y * r_scale_eff) > 1706.5:
        r_base_ty = 1706.5 - (PAEONIA_CANVAS_OY + PAEONIA_REC_BASE_Y - r_min_y * r_scale_eff)

    r_lines: list[str] = []
    cur_rx = r_base_tx0
    for ch in SUB_WORD:
        ci, (bx0, by0, bx1, by1) = r_char_to_cell[ch]
        cx = cur_rx + 0.5 * (bx0 + bx1) * r_scale_eff
        cy = r_base_ty - 0.5 * (by0 + by1) * r_scale_eff
        r_lines.append(f"    {{ {cur_rx:8.3f}f, {r_base_ty:7.3f}f, {r_scale_eff:.6f}f, {cx:8.3f}f, {cy:7.3f}f, {ci:2d}U }},")
        cur_rx += float(hmtx_s[cmap_s[ord(ch)]][0]) * scale_s * r_scale_eff + r_tracking_eff

    wm_raw = b"".join(atlas_parts)
    wm_delta = _delta_encode_u8(wm_raw)
    wm_comp = lz4_compress_block(wm_delta)

    cell_lines = [
        f"    {{ {off:6d}U, {cw:3d}U, {ch_px:3d}U, {ux0:9.3f}f, {uy0:9.3f}f, {ux1:9.3f}f, {uy1:9.3f}f }},"
        for (off, cw, ch_px, ux0, uy0, ux1, uy1) in cell_specs
    ]

    header = f"""/* SPDX-License-Identifier: Apache-2.0
 * paeonia_recovery_sdf_data.h - Precomputed signed-distance scalar fields for
 * PaeoniaOS Recovery R-B1 Option C renderer (delta + LZ4 raw block lossless).
 *
 *   1. Static 3-channel pure-geometry peony SDF (256x240x3, spread=48.0 rig units):
 *      Ch0 Crimson  #D62846 (5 main petals)
 *      Ch1 Blush    #F38FA3 (inner petal accent)
 *      Ch2 Jade     #23644C (leaf)
 *   2. Wordmark SDF atlas ({len(cell_specs)} unique cells from 17 instances):
 *      "PaeoniaOS" (8 unique, #EEEEEE)
 *      "Recovery"  (7 unique, #B4BAC5)
 *
 * Public export wordmark SDF baked reproducibly from {font_credit}
 * via scripts/gen_wordmark_header.py. Zero binary font tables included.
 */
#ifndef PAEONIA_RECOVERY_SDF_DATA_H
#define PAEONIA_RECOVERY_SDF_DATA_H

#include <stdint.h>

/* Design canvas (1360x680) centered 1:1 on 1440x3200 physical framebuffer */
#define PAEONIA_CANVAS_OX        40.0f
#define PAEONIA_CANVAS_OY        1260.0f
#define PAEONIA_DESIGN_CX        680.0f
#define PAEONIA_DESIGN_CY        340.0f

/* Official PaeoniaOS brand colors (sRGB 8-bit) */
#define PAEONIA_COL_RED_RGB24    0xD62846U
#define PAEONIA_COL_PINK_RGB24   0xF38FA3U
#define PAEONIA_COL_GREEN_RGB24  0x23644CU
#define PAEONIA_COL_PAEONIA_RGB  0xEEEEEEU
#define PAEONIA_COL_RECOVERY_RGB 0xB4BAC5U

/* R-B1 lockup geometry constants */
#define PAEONIA_S_LOCK           0.78000f
#define PAEONIA_TY_LOCK_BASE     168.400f
#define PAEONIA_TEXT_DY          (-30.000f)
#define PAEONIA_LOCK_MID_X       763.600f
#define PAEONIA_TX_LOCK          82.892f
#define PAEONIA_ICON_OX          510.500f
#define PAEONIA_ICON_OY          510.500f
#define PAEONIA_ICON_X_START     680.000f
#define PAEONIA_ICON_Y_START     340.000f
#define PAEONIA_ICON_S_START     0.58000f
#define PAEONIA_ICON_X_END       276.008f
#define PAEONIA_ICON_Y_END       339.871f
#define PAEONIA_ICON_S_END       0.33540f
#define PAEONIA_REC_TX0          442.463f
#define PAEONIA_REC_BASE_Y       431.790f

/* Static 3-channel peony SDF metadata */
#define PAEONIA_ICON_SDF_W       256
#define PAEONIA_ICON_SDF_H       240
#define PAEONIA_ICON_SDF_CH_SZ   (PAEONIA_ICON_SDF_W * PAEONIA_ICON_SDF_H)
#define PAEONIA_ICON_SDF_RAW_SZ  (3 * PAEONIA_ICON_SDF_CH_SZ)
#define PAEONIA_ICON_SDF_X0      108.000f
#define PAEONIA_ICON_SDF_Y0      140.000f
#define PAEONIA_ICON_SDF_X1      914.000f
#define PAEONIA_ICON_SDF_Y1      884.000f
#define PAEONIA_ICON_SDF_SPREAD  48.000f

/* Wordmark SDF atlas metadata */
#define PAEONIA_WM_CELL_COUNT    {len(cell_specs)}U
#define PAEONIA_WM_RAW_BYTES     {len(wm_raw)}U
#define PAEONIA_WM_SPREAD_UPM    {WM_SPREAD_UPM:.3f}f
#define PAEONIA_WM_P_LEN         {len(MAIN_WORD)}U
#define PAEONIA_WM_R_LEN         {len(SUB_WORD)}U

typedef struct {{
    uint32_t offset;
    uint16_t w;
    uint16_t h;
    float ux0;
    float uy0;
    float ux1;
    float uy1;
}} paeonia_sdf_cell_t;

typedef struct {{
    float tx;
    float ty;
    float scale;
    float cx;
    float cy;
    uint8_t cell_idx;
}} paeonia_wm_glyph_t;

static const paeonia_sdf_cell_t kPaeoniaWmCells[PAEONIA_WM_CELL_COUNT] = {{
{chr(10).join(cell_lines)}
}};

static const paeonia_wm_glyph_t kPaeoniaMainGlyphs[PAEONIA_WM_P_LEN] = {{
{chr(10).join(p_lines)}
}};

static const paeonia_wm_glyph_t kPaeoniaRecGlyphs[PAEONIA_WM_R_LEN] = {{
{chr(10).join(r_lines)}
}};

{icon_block}

{_format_c_byte_array("kPaeoniaWmSdfLz4", wm_comp)}

#endif
"""
    out_header.parent.mkdir(parents=True, exist_ok=True)
    out_header.write_text(header, encoding="utf-8")
    return {"wm_cells": len(cell_specs), "wm_raw_bytes": len(wm_raw), "wm_comp_bytes": len(wm_comp)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Rebuild paeonia_recovery_sdf_data.h wordmark atlas from a local OFL font")
    ap.add_argument("--base-header", type=Path, default=Path(__file__).resolve().parents[1] / "core/include/paeonia_recovery_sdf_data.h")
    ap.add_argument("--font", type=Path, required=True, help="Local TrueType/OpenType font path for main wordmark")
    ap.add_argument("--font-sub", type=Path, default=None, help="Optional secondary font path for subtitle wordmark")
    ap.add_argument("--out", type=Path, required=True, help="Output C header path")
    ap.add_argument("--credit", default="an open-source TrueType font", help="Font license attribution string")
    args = ap.parse_args()
    meta = generate_paeonia_recovery_sdf_header(
        args.base_header, args.font, args.font_sub or args.font, args.out, args.credit
    )
    print(f"WORDMARK_SDF_GENERATED cells={meta['wm_cells']} raw={meta['wm_raw_bytes']} lz4={meta['wm_comp_bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
