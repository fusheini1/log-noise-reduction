# Contributing to the Log Noise Reduction Pipeline

## Welcome

Thank you for contributing! The mission of this project is to turn
high-volume, noisy log streams into a small set of *explainable* clusters with
clear action recommendations — so analysts see signal, not spam. We value
clarity, determinism, and privacy-safe defaults above cleverness. Every
contribution should make the pipeline easier to operate and easier to reason
about.

## Development Setup

```bash
# Clone the repository
git clone <your-fork-url> log-noise-reduction
cd log-noise-reduction

# Install the package plus dev dependencies (pytest, ruff, mypy)
python -m pip install -e ".[dev]"

# Run the tests
python -m pytest -q                    # default suite (excludes slow)
python -m pytest -o addopts='' -q      # everything, including slow
```

Python ≥ 3.11 is required. If `make` is unavailable, run the `python ...`
commands shown in the `Makefile` directly.

## Architectural Conventions

- **Pipeline flow**: data moves through exactly one path:
  `reader → normalizer → template_engine → grouper → scorer → reporter`.
  Each stage is a pure function over the previous stage's output; do not
  bypass stages or reach into raw data from later stages.
- **Module boundaries**: `reader.py` produces `RawEvent`; `fields.py` +
  `normalizer.py` produce `NormalizedEvent`; `template_engine.py` assigns
  `template`/`signature`; `grouper.py` produces `EventCluster`; `scorer.py`
  adds `noise_score`/`recommended_action`/`reasons`/`tags`; `reporter.py`
  serializes output. Shared helpers live in `masking.py`, `utils.py`, and
  `models.py`.
- **Standard library only**: runtime code must use only the Python 3.11
  standard library. Third-party packages are allowed only for development
  (tests/lint/typecheck).
- **Privacy-safe by default**: debug and sample output never includes raw
  messages or sensitive fields unless an explicit opt-in flag
  (`--debug-include-message`) is set. New output paths must follow this rule.
- **Deterministic output**: identical input must produce byte-identical
  output. All sorting must have total, stable tie-breakers; timestamps in
  output are pinned via `--deterministic`; avoid hash-order or set-iteration
  nondeterminism.

## Code Style

- **Lint:** `make lint` (`python -m ruff check .`); ruff selects
  `E, W, F, I, UP, B, C4, SIM` with `line-length = 100`.
- **Format:** `make format` (`python -m ruff format .`); CI enforces
  `make format-check`. Run `make format` before committing.
- **Pre-commit (optional but recommended):** a `.pre-commit-config.yaml` is
  provided that runs whitespace checks, `ruff check --fix`, `ruff format`, and
  `mypy` before every commit. Install it with
  `python -m pip install pre-commit && pre-commit install`; CI runs the same
  tools directly.
- **Types:** `make typecheck` (`python -m mypy log_noise_reduction tests`);
  strict for `log_noise_reduction`, relaxed for tests. Add type hints to all
  public functions.
- **Docstrings:** every public function and module has a docstring explaining
  *what* it does and, when non-obvious, *why*.

## Testing Guidelines

- **Run the suite:** `python -m pytest -q` (fast) or
  `python -m pytest -o addopts='' -q` (`make test-all`, includes slow).
- **Add tests with every change**: new behavior requires tests; changed
  behavior requires updated tests with a comment explaining the change.
- **Naming:** test functions read as sentences: `test_groups_identical_templates`,
  `test_invalid_limit_exits_2`, `test_dataset_flag_reuses_existing_file`.
- **Markers:** long-running or heavy tests use `@pytest.mark.slow` (excluded
  from the default suite via `pytest.ini`); performance tests may also use
  `@pytest.mark.benchmark`. Run them with `python -m pytest -m slow -q`.
- **Fixtures:** use `tmp_path` for output files and `capsys` for stdout/stderr
  assertions; prefer calling `main([...])` directly over subprocesses.

## Pull Request Process

1. Create a feature branch off the latest `main`:
   `git checkout -b feature/your-change`.
2. Implement the change with tests and documentation updates
   (`docs/OPERATIONS.md`, `README.md`, or `data/README.md` as relevant).
3. Make everything pass locally:
   ```bash
   make test-all
   make lint
   make typecheck
   make format-check
   ```
4. Open a PR with a clear description: what changed, why, and how it was
   verified. Reference related issues.

## Adding New Features

- **New template definitions**: add a `TemplateDefinition` to
  `log_noise_reduction/templates.py`; strict matching and the adaptive
  fallback pick it up automatically. Add a unit test in `tests/` that asserts
  the template and signature.
- **New scoring rules**: add indicators in `log_noise_reduction/scorer.py`
  and verify the effect on the labeled dataset via
  `scripts/evaluate_scoring.py` (and the benchmark). Update the scoring
  config defaults/schema if thresholds are involved, and re-run
  `make baseline` if global metrics intentionally change.
- **New config sections**: add defaults to `config/default.json`, validation
  in `log_noise_reduction/config.py`, and schema entries in
  `config/schema.json` (keep sections permissive until fully implemented).
  Update `docs/OPERATIONS.md`'s config reference.
- **New input formats**: extend `reader.py` format hints and the
  `fields.py` extractors; the smoke script
  (`scripts/smoke_template_pipeline.py`) exercises reader → normalizer →
  template_engine directly.

## Reporting Issues

- **Bugs** — include the exact command, the input shape (or a minimal
  reproducer, ideally with `--limit` and `--events-output`), the expected vs
  actual output, and the Python version. Mention the exit code if the CLI
  failed (`0`/`1`/`2`/`3`; the benchmark also uses `4` for regression).
- **Feature requests**: describe the problem you're solving, not just the
  proposed solution, and note which pipeline stage it touches.
- **Security/privacy concerns** — report privately; never paste real log
  content into issues. The project follows a privacy-safe-by-default output
  model and treats raw-log leakage as a bug.

Thank you for helping keep this project clean, deterministic, and boring in
the best way possible.
