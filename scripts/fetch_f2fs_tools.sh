#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetch upstream GPL-2.0-only f2fs-tools 1.17.0 at local image-build time.
# Upstream f2fs-tools sources are intentionally NOT vendored inside Apache-2.0 PaeoniaOS/recovery
# to preserve clean license separation.
set -euo pipefail

OUT_DIR="${1:-build/f2fs-tools-1.17.0}"
UPSTREAM_URL="https://git.kernel.org/pub/scm/linux/kernel/git/jaegeuk/f2fs-tools.git"
PINNED_COMMIT="83fd39a"

if [ -d "${OUT_DIR}/.git" ]; then
    echo "f2fs-tools checkout already exists at ${OUT_DIR}"
    exit 0
fi

mkdir -p "$(dirname "${OUT_DIR}")"
git clone --depth 1 --branch v1.17.0 "${UPSTREAM_URL}" "${OUT_DIR}"
echo "Fetched upstream f2fs-tools (expected base ${PINNED_COMMIT}) into ${OUT_DIR}"
echo "Build static mkfs.f2fs / fsck.f2fs separately under GPL-2.0-only for device image assembly."
