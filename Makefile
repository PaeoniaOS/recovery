# SPDX-License-Identifier: Apache-2.0
CC ?= clang
BUILD_DIR ?= build

.PHONY: all test test-log-export test-charger test-sanitizers hygiene verify clean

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

hygiene:
	@GATE_BASE=""; \
	if [ -n "$$PAEONIA_ORG_GITHUB_DIR" ]; then \
		GATE_BASE="$$PAEONIA_ORG_GITHUB_DIR"; \
	elif [ ! -L "../.github" ] && [ ! -L "../.github/scripts" ] && [ ! -L "../.github/scripts/hygiene_gate.py" ] && [ -f "../.github/scripts/hygiene_gate.py" ]; then \
		GATE_BASE="../.github"; \
	fi; \
	if [ -z "$$GATE_BASE" ] || [ -L "$$GATE_BASE/scripts" ] || [ -L "$$GATE_BASE/scripts/hygiene_gate.py" ] || [ ! -f "$$GATE_BASE/scripts/hygiene_gate.py" ]; then \
		echo "error: safe PaeoniaOS/.github/scripts/hygiene_gate.py not found (symlinks rejected)." >&2; \
		echo "hint: clone https://github.com/PaeoniaOS/.github into ../.github or set PAEONIA_ORG_GITHUB_DIR=<dir>." >&2; \
		exit 1; \
	fi; \
	PYTHONDONTWRITEBYTECODE=1 python3 -O -B "$$GATE_BASE/scripts/hygiene_gate.py" --root . --profile recovery

verify:
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan --test-src tests/test_recovery_core.c
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan --test-src tests/test_rec_log_export.c
	python3 -B scripts/run_host_tests.py --cc "$(CC)" --build-dir "$(BUILD_DIR)" --modes normal asan_ubsan tsan --test-src tests/test_charger_mode.c

clean:
	python3 -B -c 'import shutil, pathlib; p = pathlib.Path("$(BUILD_DIR)"); p.exists() and shutil.rmtree(p)'
