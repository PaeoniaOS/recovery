#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Public repository hygiene gate for UniOHOS/recovery."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_EXTS = (
    ".so", ".ko", ".img", ".erofs", ".hap", ".apk", ".ta", ".bin", ".fw",
    ".dtb", ".dtbo", ".o", ".a", ".pyc", ".key", ".pem", ".der",
    ".ttf", ".otf", ".sdf", ".png", ".jpg", ".jpeg", ".webp", ".bmp",
    ".zip", ".gz", ".xz", ".zst",
)
RX_HOST_HOME = re.compile(r"/home/(?!runner\b|ubuntu\b|user\b|dijun\b|debian\b|uniohos\b)[A-Za-z0-9._-]+")
RX_GPL_IN_APACHE = re.compile(r"SPDX-License-Identifier:\s*(?:L?GPL-(?:2|3)\.[0-9](?!.*Linux-syscall-note))")
RX_PRIV_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
RX_CJK = re.compile(r"[\u4e00-\u9fff]")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    files = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"]).decode("utf-8").split("\0")
    issues: list[str] = []
    for rel in files:
        if not rel:
            continue
        p = root / rel
        if not p.is_file():
            continue
        if p.suffix.lower() in FORBIDDEN_EXTS:
            issues.append(f"forbidden_ext:{rel}")
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if "\u00b7" in txt or "\u30fb" in txt:
            issues.append(f"middledot:{rel}")
        if RX_HOST_HOME.search(txt):
            issues.append(f"host_home:{rel}")
        if RX_PRIV_KEY.search(txt):
            issues.append(f"private_key:{rel}")
        if RX_GPL_IN_APACHE.search(txt):
            issues.append(f"gpl_in_apache:{rel}")
        if rel.endswith(".md") and not rel.endswith(".zh-CN.md"):
            if RX_CJK.search(txt.replace("简体中文", "")):
                issues.append(f"cjk_in_en_md:{rel}")
    if issues:
        for item in issues[:25]:
            print(f"HYGIENE_FAIL: {item}", file=sys.stderr)
        return 1
    print(f"HYGIENE_PASS scanned={len([f for f in files if f])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
