# AGENTS.md (PaeoniaOS/recovery)

## 1. Identity & Real Status
- **Repository**: `PaeoniaOS/recovery` - Hardware-independent pure-C11 graphical recovery environment (PaeoniaOS Recovery).
- **Real Status**: `Host-Tested-Only` (CI and clean-container host checks only; downstream hardware bring-up is out-of-band).
- **Scope**: Tooling and source components for porting; **not** a standalone operating system, with **zero** vendor closed-source images, firmware, or proprietary binaries committed.

## 2. Directory Ownership & Key Symbols
- `core/`: 20 pure-C11 modules (`rec_ui`, `rec_charger`, `paeonia_vec_raster.c`, `rec_boot_ctrl`, `rec_fastbootd`, `rec_pin_auth`).
- `third_party/lvgl/`: trimmed LVGL v9.2.2 C subset.
- `tests/`: `test_recovery_core.c`, `test_rec_log_export.c`, `test_charger_mode.c`.
- `scripts/`: `run_host_tests.py`, `gen_wordmark_header.py`, `fetch_f2fs_tools.sh`.
- `.paeonia-hygiene.json`: declares `profile: recovery` for the unified `PaeoniaOS/.github` hygiene gate (`make hygiene` thin wrapper).

## 3. Clean-Container Verified Commands & CI Boundary
```bash
make hygiene
make CC=clang verify
```
- **CI Verifies**: hygiene and host C11 sanitizer suites (normal, ASan/UBSan/LSan, TSan) across 20 core modules.
- **CI Does NOT Verify**: ARM64 cross-builds, external f2fs-tools image packing, or on-device display/touch/USB checks.

## 4. Hard Invariants
- **DCO 1.1**: Every commit requires `Signed-off-by: Name <email>` (`git commit -s`); preserve single-branch `main`.
- **License Boundary**: `Apache-2.0` core; trimmed `third_party/lvgl/` is `MIT` (unused `lv_font_simsun_{14,16}_cjk.c` pruned). Never mix `GPL-2.0-only` code into `Apache-2.0`/`MIT` directories or vice versa.
- **Zero Blobs & Zero Private URLs**: No vendor firmware/binaries/closed-source images, no workstation paths, and no uncreated/private repository 404 URLs.
- **No Middot Punctuation**: Keep docs, comments, and templates free of middot characters (`U+00B7` and `U+30FB`).
- **Cross-Repo Doc Sync**: On push/PR changes affecting layout, CLI, or status, sync this `README.md`/`README.zh-CN.md`, `PaeoniaOS/docs`, `PaeoniaOS/PaeoniaOS` (`manifests/devices.toml`), `PaeoniaOS/devices`, and org profile READMEs.

## 5. Anti-Hallucination & Known Limits
- Pass `CC=clang` for full 3-mode verification (`normal`, `asan_ubsan`, `tsan`); host `gcc` may reject strict sanitizer/warning flags.
- `scripts/gen_wordmark_header.py` requires `numpy` and `fonttools` plus local SIL OFL 1.1 fonts; `f2fs-tools 1.17.0` (`GPL-2.0-only`) is fetched externally via `scripts/fetch_f2fs_tools.sh`.
- Board-specific DRM, touch, haptics, and USB FunctionFS live downstream in `PaeoniaOS-Devices/*-bsp/common/recovery-platform/`.
- Do not invent unexported scripts, unverified commands, or synthetic device test results; cite exact paths and exit codes.

## 6. PR Discipline
- Keep PRs in **Draft** until local self-checks, DCO sign-off, and cross-repo doc updates are complete.
- Do not insert bare `@username` or `@org/team` mentions in PR text, templates, or code comments.
- Preserve Scheme 1 single-user `.github/CODEOWNERS` routing (no `@.../team-*` entries).
