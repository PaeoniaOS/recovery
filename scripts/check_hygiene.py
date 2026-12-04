#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Public repository hygiene gate for UniOHOS/recovery."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_EXTS = (
    ".so", ".ko", ".img", ".erofs", ".hap", ".apk", ".ta", ".bin", ".fw",
    ".dtb", ".dtbo", ".aml", ".o", ".a", ".pyc", ".key", ".pem", ".der", ".p12",
    ".ttf", ".otf", ".sdf",
    ".zip", ".tar", ".gz", ".xz", ".zst", ".7z", ".rar",
)
IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".ico")
ALLOWED_IMAGE_PREFIXES = ("docs/", "brand/", "assets/")
RX_HOST_HOME = re.compile(r"(?<![A-Za-z0-9_./-])/home/(?!runner\b|ubuntu\b|user\b|debian\b|uniohos\b|builder\b|dev\b|yourname\b)[A-Za-z0-9._-]+/")
RX_MACOS_HOME = re.compile(r"(?<![A-Za-z0-9_./-])/Users/(?!runner\b|user\b|yourname\b|currentUser\b)[A-Za-z0-9._-]+/")
RX_GPL_IN_APACHE = re.compile(r"SPDX-License-Identifier:\s*(?:L?GPL-(?:2|3)\.[0-9](?!.*Linux-syscall-note))")
RX_PRIV_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")
RX_CJK = re.compile(r"[\u4e00-\u9fff]")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    files = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"]).decode("utf-8").split("\0")
    issues: list[str] = []
    for rel in files:
        if not rel:
            continue
        p = root / rel
        if p.is_symlink():
            if not p.exists():
                issues.append(f"broken_symlink:{rel}")
            continue
        if not p.is_file():
            continue
        ext = p.suffix.lower()
        if ext in FORBIDDEN_EXTS:
            issues.append(f"forbidden_ext:{rel}")
            continue
        if ext in IMAGE_EXTS:
            if not rel.startswith(ALLOWED_IMAGE_PREFIXES):
                issues.append(f"image_outside_allowed_dir:{rel}")
            continue
        raw = p.read_bytes()
        if b"\x00" in raw:
            issues.append(f"binary_nul:{rel}")
            continue
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            issues.append(f"non_utf8:{rel}")
            continue
        if RX_HOST_HOME.search(txt) or RX_MACOS_HOME.search(txt):
            issues.append(f"host_home:{rel}")
        if RX_PRIV_KEY.search(txt):
            issues.append(f"private_key:{rel}")
        if RX_GPL_IN_APACHE.search(txt):
            issues.append(f"gpl_in_apache:{rel}")
        if rel.endswith(".md") and not rel.endswith(".zh-CN.md"):
            if RX_CJK.search(txt.replace("简体中文", "")):
                issues.append(f"cjk_in_en_md:{rel}")

    base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    rev_range = f"origin/{base_ref}..HEAD" if base_ref else "HEAD~20..HEAD"
    try:
        revs = subprocess.check_output(
            ["git", "-C", str(root), "rev-list", "--no-merges", rev_range],
            stderr=subprocess.DEVNULL,
            text=True,
        ).splitlines()
    except subprocess.CalledProcessError:
        revs = subprocess.check_output(
            ["git", "-C", str(root), "rev-list", "--no-merges", "--all"], text=True
        ).splitlines()
    for rev in revs:
        if not rev.strip():
            continue
        body = subprocess.check_output(
            ["git", "-C", str(root), "show", "-s", "--format=%B", rev], text=True
        )
        if "Signed-off-by:" not in body:
            issues.append(f"missing_dco:{rev[:12]}")

    if issues:
        for item in issues[:25]:
            print(f"HYGIENE_FAIL: {item}", file=sys.stderr)
        return 1
    print(f"HYGIENE_PASS scanned={len([f for f in files if f])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
