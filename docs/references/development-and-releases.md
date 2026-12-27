# Development, Verification, and Release Workflow

Use this guide when updating compiled Gitleaks rules, running local quality gates, or publishing a new version of `py-gitleaks` to PyPI.

## Purpose

Provides the repeatable local validation and release steps for maintaining rule-catalog freshness, ReDoS safety, Gitleaks binary differential parity, and PyPI OIDC publishing.

## Preconditions

- Python `>=3.12` and `uv` installed locally (`pyproject.toml`).
- Local `gitleaks` `v8.30.1` on `PATH` for complete differential verification; `GITLEAKS_BIN` overrides the binary in the report and decoding suites. Without the oracle, live parity tests skip.
- For PyPI releases: Pending/Active GitHub OIDC Trusted Publisher registered on PyPI for `adam-jackson-cf/py-gitleaks` (`release.yml`, environment `pypi`).

## Steps

1. Bootstrap the development environment:
   ```bash
   uv sync
   ```
2. Regenerate the compiled rule catalog whenever `config/gitleaks.toml` or `src/py_gitleaks/re2_compat.py` changes:
   ```bash
   uv run python scripts/compile_rules.py
   ```
3. Run the fast edit gate during development (catalog freshness, `ruff`, `mypy --strict`, unit/CLI/corpus tests):
   ```bash
   bash checks/run.sh --tier edit
   ```
4. Run the full CI gate before committing or tagging (adds 221-rule 100 KB adversarial ReDoS tests, Go binary differential parity, `uv build`, `twine check --strict`, and isolated `--no-deps` wheel and sdist smoke tests):
   ```bash
   bash checks/run.sh --tier ci
   ```
5. Cut a release by updating `__version__` in `src/py_gitleaks/__init__.py` and `CHANGELOG.md`, committing to `main`, and pushing a matching `v*` tag:
   ```bash
   git tag v0.2.0
   git push origin v0.2.0
   ```
   `.github/workflows/release.yml` verifies that the tag matches `py_gitleaks.__version__`, runs all checks and `twine check --strict`, builds the wheel, sdist, CycloneDX SBOM, and SHA-256 checksums, publishes to PyPI via OIDC (`uv publish --trusted-publishing always`), and creates the GitHub Release.

## What To Check

- `uv run python scripts/compile_rules.py --check` reports `222 total: 221 content, 1 path-only` and exits `0`.
- `bash checks/run.sh --tier ci` exits `0` with all `pytest` suites, `ruff`, `mypy --strict`, `twine check --strict`, and isolated `--no-deps` wheel/sdist CLI smoke tests passing.
- On release tags, the `Release` workflow in `.github/workflows/release.yml` completes green and `py-gitleaks` shows the new version on PyPI.

## Related Docs

- [README.md](../../README.md): Quick install, quick start, and core concepts.
- [cli-and-api.md](cli-and-api.md): CLI flags, Python API catalog, and TOML config keys.
