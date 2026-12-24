# py-gitleaks

Zero-dependency, Python 3.12+ port of Gitleaks (`v8.30.1`) secret detection and
span-preserving redaction engine.

> **PyPI distribution name:** `py-gitleaks` · **Python import name:** `gitleaks_py`

- **222 compiled rules** (221 content rules + 1 path-only rule `pkcs12-file`) compiled from vendored `config/gitleaks.toml` (MIT licensed)
- **Zero runtime dependencies** — pure Python stdlib (`re`, `math`, `base64`, `urllib.parse`, `tomllib`, `dataclasses`, `pathlib`)
- **Aho-Corasick O(n) keyword prefilter** — zero regexes execute on benign text without matching keywords
- **Shannon entropy gating** + **global & per-rule allowlists** (`OR`/`AND` conditions, `paths`, `regexTarget` `secret`/`match`/`line`, and `generic-api-key`'s ~900 stopwords)
- **Custom TOML config extensions** (`[extend] useDefault = true`, `path`, `disabledRules`, custom `[[rules]]`, custom `[allowlist]`) via stdlib `tomllib`
- **Bounded base64 & URL percent-decode pass** with exact `(start_offset, end_offset)` span mapping
- **Compile-time ReDoS hardening** + leading-prefix hoisting (`<8 ms` worst-case on 100 KB adversarial inputs across all 221 rules; median `0.28 ms`)
- **Pluggable `RegexAdapter` protocol** (defaults to stdlib `re` with ASCII word/digit semantics; compatible with drop-in `google-re2` adapters)
- **CLI included** (`py-gitleaks` / `python -m gitleaks_py`) with `scan` and `redact` subcommands
- **Empirical differential parity verified** directly against the real `gitleaks v8.30.1` Go CLI binary (0 mismatches across 72 scenarios + real repository scans)

## Installation

```bash
pip install py-gitleaks
# or with uv
uv add py-gitleaks
```

## Quick Start (Python API)

```python
from pathlib import Path
from gitleaks_py import (
    Finding,
    Scanner,
    ScannerConfig,
    create_scanner,
    load_toml_config,
    redact,
    scan,
    scan_file,
    scan_files,
)

# Direct string scanning and span-preserving redaction
token = "ghp_" + "ExampleSyntheticTokenValue0123456789"
findings = scan(f"export GITHUB_TOKEN={token}\n", file_path="deploy.sh")
result = redact(f'export GITHUB_TOKEN="{token}"')
assert result.text == 'export GITHUB_TOKEN="[REDACTED]"'

# Safe Gitleaks-compatible JSON serialization (redacted by default)
report_items = [f.to_gitleaks_dict() for f in findings]

# Custom Gitleaks TOML extension ([extend] useDefault = true)
scanner = create_scanner(config_path=Path("path/to/gitleaks.toml"))
file_findings = scanner.scan_files([Path("src/app.py")], root=Path("."))
```

## CLI Usage

```bash
# Scan a directory and emit Gitleaks-compatible redacted JSON
py-gitleaks scan ./src --json

# Scan with a custom [extend] Gitleaks TOML config
py-gitleaks scan ./src --config ./gitleaks.toml --json --report-path report.json

# Scan or redact stdin
cat deploy.log | py-gitleaks redact > deploy.clean.log

# Also runnable via python -m
python -m gitleaks_py --version
```

## Empirical Parity & Benchmark Summary

Verified against local `gitleaks v8.30.1` on Apple Silicon (Python 3.14):

| Suite / Target | Scope | Parity vs `gitleaks 8.30.1` | `py-gitleaks` | Go `gitleaks dir` | Go staged (`SecretsAnalyzer`) |
|---|---|---|---:|---:|---:|
| Default parity corpus | 56 scenarios (36 `gitleaks-ts` + 20 expanded) | **0 mismatches** | — | — | — |
| Enaible custom TOML corpus | 16 scenarios (`basic-auth-credentials`, `secret-keyword`) | **0 mismatches** | — | — | — |
| `enaible-analyzers/src` | 300 files (2,842 KB) | **0 mismatches** (0/0 findings) | **271.3 ms** | 321.7 ms | 316.2 ms |
| `enaible-analyzers/tests/fixtures` | 31 files (10 KB) | **0 mismatches** (0/0 findings) | **2.9 ms** | 202.0 ms | 210.4 ms |
| `enaible-analyzers/tests` | 339 files (53,713 KB) | **0 mismatches** (7/7 findings) | **214.2 ms** | 281.7 ms | 314.6 ms |
| 221-rule ReDoS adversarial fuzz | 100 KB keyword-stuffed input per rule | **0 rules > 15 ms** (max `7.17 ms`, median `0.28 ms`) | — | — | — |

## Integrating with `enaible-analyzers` (`SecretsAnalyzer`)

To replace the managed Go `gitleaks` binary and tempdir symlink staging in
`src/enaible/analyzers/security/secrets_analyzer.py`:

1. **Add dependency** in `enaible-analyzers/pyproject.toml`:
   ```toml
   dependencies = [
     "py-gitleaks>=0.1.0",
   ]
   ```
2. **Initialize a cached in-process scanner** in `SecretsAnalyzer.__init__`:
   ```python
   from gitleaks_py import DEFAULT_CATALOG, __version__ as GITLEAKS_PY_VERSION, create_scanner

   self._scanner = create_scanner(config_path=self._gitleaks_config_path)
   ```
   Remove `_check_gitleaks_availability()`, `resolve_managed_binary("gitleaks")`,
   `_stage_file()`, `tempfile.TemporaryDirectory`, and `run_secrets_process` usage.
3. **Update `_provenance()` and `get_analyzer_metadata()`**:
   ```python
   def _provenance(self) -> dict[str, Any]:
       return {
           "tool": "py-gitleaks",
           "version": GITLEAKS_PY_VERSION,
           "baseline": DEFAULT_CATALOG.gitleaks_version,
       }
   ```
4. **Replace `_scan_files(self, files, root)` with direct in-process scanning**:
   ```python
   def _scan_files(self, files: list[Path], root: Path) -> list[dict[str, Any]]:
       raw_items: list[dict[str, Any]] = []
       for file_path in files:
           resolved = file_path.resolve()
           try:
               rel = canonical_repo_path(resolved, root)
           except ValueError:
               rel = file_path.name
           for finding in self._scanner.scan_file(resolved, display_path=rel):
               raw_items.append(finding.to_gitleaks_dict(redact=True))
       return self._convert_findings(raw_items, root, root, {})
   ```
   Because `Finding.to_gitleaks_dict(redact=True)` emits the exact Gitleaks JSON keys
   (`RuleID`, `Description`, `StartLine`, `File`, `Entropy`, redacted `Secret`/`Match`),
   `SecretsAnalyzer._convert_findings()`, canonical type mapping, role capping, and
   non-prod entropy filtering continue working unchanged.
5. **Remove `gitleaks` from managed binary provisioning** (the 6-platform SHA-256
   download manifest in `enaible/analyzers/tooling.py` and `enaible install`).

## Publishing Releases (PyPI Trusted Publishing)

This repository uses GitHub Actions OIDC Trusted Publishing (`.github/workflows/release.yml`)
with zero long-lived PyPI API tokens:

1. **One-time PyPI setup:** In PyPI (and optionally TestPyPI) → **Account Settings → Publishing → Add a new pending publisher**:
   - **PyPI Project Name:** `py-gitleaks`
   - **Owner:** `adam-jackson-cf`
   - **Repository name:** `gitleaks-py`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi` (and `testpypi` on TestPyPI)
2. **One-time GitHub setup:** Create GitHub repository environments named `pypi` (and optionally `testpypi`).
3. **Cut a release:**
   ```bash
   # Bump __version__ in src/gitleaks_py/__init__.py and update CHANGELOG.md
   git tag v0.1.0
   git push origin v0.1.0
   ```
   Pushing `v*` validates the tag against `gitleaks_py.__version__`, runs all checks and
   `twine check --strict`, builds the wheel + sdist + CycloneDX SBOM + SHA-256 checksums,
   publishes to PyPI via OIDC, and creates the GitHub Release automatically.

## Development & Quality Gates

```bash
uv run python scripts/compile_rules.py          # Compile config/gitleaks.toml -> src/gitleaks_py/rules_generated.py
uv run python scripts/compile_rules.py --check  # Verify generated catalog matches config/gitleaks.toml
bash checks/run.sh --tier edit                  # Fast edit loop (catalog check, ruff, mypy, unit + CLI + corpus tests)
bash checks/run.sh --tier ci                    # Full CI gate (ReDoS fuzz, Go binary parity, twine check, wheel+sdist smoke)
```

## License

MIT License — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
(upstream Gitleaks `v8.30.1` rule catalog, MIT License).
