# SPDX-License-Identifier: Apache-2.0
CC ?= clang
BUILD_DIR ?= build

.PHONY: all test test-sanitizers verify clean

all: test

test:
	python3 scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal --test-src tests/test_recovery_core.c

test-sanitizers:
	python3 scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes asan_ubsan tsan --test-src tests/test_recovery_core.c

verify:
	python3 scripts/check_hygiene.py
	python3 scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan --test-src tests/test_recovery_core.c

clean:
	python3 -c 'import shutil, pathlib; p = pathlib.Path("$(BUILD_DIR)"); p.exists() and shutil.rmtree(p)'
