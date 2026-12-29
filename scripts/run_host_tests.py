#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Parallel multi-mode host test runner (Normal, ASan+UBSan, TSan) with FORTIFY_SOURCE=3."""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

LVGL_KEEP_PREFIXES = (
    "core", "display", "draw/lv_", "draw/sw", "draw/convert", "font", "indev",
    "layouts", "libs/tiny_ttf", "libs/bin_decoder", "misc", "osal/lv_os_none.c",
    "osal/lv_os.c", "others/observer", "stdlib", "themes", "tick",
    "widgets/arc", "widgets/bar", "widgets/button", "widgets/image",
    "widgets/label", "widgets/line", "widgets/slider", "widgets/spinner", "widgets/switch",
    "widgets/objx_templ", "lv_init.c", "lv_api_map",
)

CORE_SRC_NAMES = [
    "paeonia_vec_raster.c",
    "rec_lz4.c",
    "rec_crypto.c",
    "rec_boot_ctrl.c",
    "rec_pin_auth.c",
    "rec_liblp.c",
    "rec_fastbootd.c",
    "rec_ota_engine.c",
    "rec_storage_box.c",
    "rec_log_export.c",
    "rec_file_mgr.c",
    "rec_hdc_sideload.c",
    "rec_i18n.c",
    "rec_intro_anim.c",
    "rec_screen_guard.c",
    "rec_sdf_icons.c",
    "rec_terminal.c",
    "rec_wifi.c",
    "rec_charger.c",
    "rec_ui.c",
]


def collect_lvgl_sources(rec_root: Path) -> list[Path]:
    lv_src = rec_root / "third_party" / "lvgl" / "src"
    out: list[Path] = []
    for p in sorted(lv_src.rglob("*.c")):
        if "simsun" in p.name.lower():
            continue
        rel = p.relative_to(lv_src).as_posix()
        if any(rel.startswith(pref) for pref in LVGL_KEEP_PREFIXES):
            out.append(p)
    return out


def run_mode(
    rec_root: Path,
    cc: str,
    build_dir: Path,
    mode: str,
    extra_incs: list[Path],
    extra_srcs: list[Path],
    test_src: Path,
    workers: int,
) -> None:
    mode_dir = build_dir / f"{mode}_{test_src.stem}"
    (mode_dir / "lvgl").mkdir(parents=True, exist_ok=True)
    (mode_dir / "own").mkdir(parents=True, exist_ok=True)

    inc_flags = [
        "-I", str(rec_root / "core" / "include"),
        "-I", str(rec_root / "third_party" / "lvgl"),
        "-I", str(rec_root / "third_party" / "lvgl" / "src"),
    ]
    for inc in extra_incs:
        inc_flags.extend(["-I", str(inc)])

    base_flags = [
        "-std=c11", "-O2", "-g", "-DLV_CONF_INCLUDE_SIMPLE=1",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
    ]
    own_warn = ["-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter"]
    cc_ver = subprocess.run([cc, "--version"], capture_output=True, text=True).stdout.lower()
    if "clang" not in cc_ver:
        # GCC treats FORTIFY warn_unused_result and bounded snprintf truncation as -Werror.
        own_warn.extend(["-Wno-unused-result", "-Wno-format-truncation"])

    san_own: list[str] = []
    san_lv: list[str] = []
    run_env = os.environ.copy()
    if mode == "asan_ubsan":
        san_own = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        san_lv = ["-fsanitize=address,undefined", "-fno-sanitize=function", "-fno-omit-frame-pointer"]
        run_env["ASAN_OPTIONS"] = "detect_leaks=1:allocator_may_return_null=0:halt_on_error=1"
        run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    elif mode == "tsan":
        san_own = ["-fsanitize=thread", "-fno-omit-frame-pointer"]
        san_lv = ["-fsanitize=thread", "-fno-omit-frame-pointer"]
        run_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    lv_srcs = collect_lvgl_sources(rec_root)
    own_srcs = [rec_root / "core" / "src" / n for n in CORE_SRC_NAMES] + list(extra_srcs) + [test_src]

    jobs: list[list[str]] = []
    objs: list[str] = []
    for idx, s in enumerate(lv_srcs):
        o = mode_dir / "lvgl" / f"lv_{idx:03d}.o"
        objs.append(str(o))
        jobs.append([cc, *base_flags, *san_lv, *inc_flags, "-c", str(s), "-o", str(o)])
    for idx, s in enumerate(own_srcs):
        o = mode_dir / "own" / f"own_{idx:03d}.o"
        objs.append(str(o))
        extra = ["-O3", "-fno-math-errno", "-fno-trapping-math"] if s.name in ("rec_intro_anim.c", "paeonia_vec_raster.c") else []
        jobs.append([cc, *base_flags, *own_warn, *extra, *san_own, *inc_flags, "-c", str(s), "-o", str(o)])

    def compile_one(cmd: list[str]) -> None:
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"Compile failed ({mode}): {' '.join(cmd)}\n{r.stderr}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(compile_one, jobs))

    out_bin = mode_dir / "test_runner"
    link_cmd = [cc, *san_own, *objs, "-lm", "-lpthread", "-o", str(out_bin)]
    lr = subprocess.run(link_cmd, capture_output=True, text=True)
    if lr.returncode != 0:
        raise RuntimeError(f"Link failed ({mode}):\n{lr.stderr}")

    out_log = mode_dir / "test_stdout.log"
    err_log = mode_dir / "test_stderr.log"
    with out_log.open("wb") as fo, err_log.open("wb") as fe:
        try:
            rr = subprocess.run(
                [str(out_bin)],
                env=run_env,
                stdin=subprocess.DEVNULL,
                stdout=fo,
                stderr=fe,
                timeout=120,
            )
        except subprocess.TimeoutExpired as exc:
            sys.stdout.write(out_log.read_text(encoding="utf-8", errors="replace"))
            sys.stderr.write(err_log.read_text(encoding="utf-8", errors="replace"))
            raise RuntimeError(
                f"Test run timed out ({mode}, {test_src.name}) after {exc.timeout}s"
            ) from exc
    sys.stdout.write(out_log.read_text(encoding="utf-8", errors="replace"))
    sys.stderr.write(err_log.read_text(encoding="utf-8", errors="replace"))
    if rr.returncode != 0:
        raise RuntimeError(f"Test run failed ({mode}, {test_src.name}) exit={rr.returncode}")
    print(f"[PASS] suite={test_src.name} mode={mode}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run PaeoniaOS Recovery host test suite")
    ap.add_argument("--rec-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--cc", default=os.environ.get("CC", "clang"))
    ap.add_argument("--build-dir", type=Path, required=True)
    ap.add_argument("--modes", nargs="+", default=["normal"], choices=["normal", "asan_ubsan", "tsan"])
    ap.add_argument("--extra-inc", type=Path, action="append", default=[])
    ap.add_argument("--extra-src", type=Path, action="append", default=[])
    ap.add_argument("--test-src", type=Path, required=True)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 4)
    args = ap.parse_args()

    for m in args.modes:
        run_mode(
            args.rec_root.resolve(),
            args.cc,
            args.build_dir.resolve(),
            m,
            [p.resolve() for p in args.extra_inc],
            [p.resolve() for p in args.extra_src],
            args.test_src.resolve(),
            max(1, args.workers),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
