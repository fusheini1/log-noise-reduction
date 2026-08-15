# Log Noise Reduction Pipeline — developer convenience targets.
#
# Run `make help` to list every target. Windows users without make can run the
# exact commands shown under each target directly.

.PHONY: help install test test-all run benchmark eval baseline lint format format-check typecheck clean

## help: Print a summary of all available targets.
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //' | column -t -s ':'

## install: Install development dependencies (pytest, ruff, mypy).
install:
	python -m pip install -e ".[dev]"

## test: Run the default test suite (excludes slow/benchmark tests).
test:
	python -m pytest -q

## test-all: Run all tests including slow and benchmark tests.
test-all:
	python -m pytest -o addopts='' -q

## run: Run the pipeline on the sample data (sample_auth.log).
run:
	python log_parser.py --input sample_auth.log --output grouped_events.json --deterministic

## benchmark: Run the full benchmark evaluation with the regression gate.
benchmark:
	python scripts/run_benchmark.py --count 2000 --seed 1337 --fail-on-regression

## eval: Compare scoring metrics against the committed baseline.
eval:
	@if [ ! -f data/benchmark/baseline_metrics.json ]; then \
		echo "data/benchmark/baseline_metrics.json not found - generating a fresh baseline first"; \
		$(MAKE) baseline; \
	fi
	python scripts/evaluate_scoring.py --count 500 --seed 1337 --baseline data/benchmark/baseline_metrics.json

## baseline: Generate and save a fresh baseline metrics file.
baseline:
	python scripts/evaluate_scoring.py --count 500 --seed 1337 --output data/benchmark/baseline_metrics.json
	@echo "baseline saved: data/benchmark/baseline_metrics.json"

## lint: Run ruff checks.
lint:
	python -m ruff check .

## format: Auto-format the codebase with ruff format.
format:
	python -m ruff format .

## format-check: Verify formatting without changing files (CI).
format-check:
	python -m ruff format --check .

## typecheck: Run mypy over the package and tests.
typecheck:
	python -m mypy log_noise_reduction tests

## clean: Remove temporary and generated output files.
clean:
	rm -rf out/ grouped_events.json data/benchmark/benchmark_results.json
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache .mypy_cache .ruff_cache build/ dist/ *.egg-info
