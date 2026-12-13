# SPDX-License-Identifier: Apache-2.0
CC ?= clang
BUILD_DIR ?= build

.PHONY: all test test-log-export test-charger test-sanitizers verify clean

all: test test-log-export test-charger

test:
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal --test-src tests/test_recovery_core.c

test-log-export:
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal --test-src tests/test_rec_log_export.c

test-charger:
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal --test-src tests/test_charger_mode.c

test-sanitizers:
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes asan_ubsan tsan --test-src tests/test_recovery_core.c
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes asan_ubsan tsan --test-src tests/test_rec_log_export.c
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes asan_ubsan tsan --test-src tests/test_charger_mode.c

verify:
	python3 -B scripts/check_hygiene.py
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan --test-src tests/test_recovery_core.c
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan --test-src tests/test_rec_log_export.c
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan --test-src tests/test_charger_mode.c

clean:
	python3 -B -c 'import shutil, pathlib; p = pathlib.Path("$(BUILD_DIR)"); p.exists() and shutil.rmtree(p)'
