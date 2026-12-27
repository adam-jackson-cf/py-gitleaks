<div align="center">

<h1>py-gitleaks</h1>

**Detect and redact hardcoded secrets in Python using Gitleaks v8.30.1 rules with zero external dependencies.**

![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Gitleaks Baseline](https://img.shields.io/badge/gitleaks%20rules-v8.30.1-informational)

</div>

## Quick Install

Prerequisites:

- Python `>=3.12`

Install from PyPI:

```bash
pip install py-gitleaks
```

## Quick Start

Scan a string or redact secrets in place using the compiled Gitleaks rule catalog:

```python
from py_gitleaks import redact, scan

token = "ghp_" + "ExampleSyntheticTokenValue0123456789"
findings = scan(f"export GITHUB_TOKEN={token}\n", file_path="deploy.sh")
result = redact(f'export GITHUB_TOKEN="{token}"')

assert findings[0].rule_id == "github-pat"
assert result.text == 'export GITHUB_TOKEN="[REDACTED]"'
```

This runs the Aho-Corasick keyword prefilter, Shannon entropy check, and allowlist rules in-process, returning structured `Finding` objects and span-preserving redacted text with zero subprocesses.

You can also scan files or directories from the command line with a custom Gitleaks TOML extension (`[extend] useDefault = true`):

```bash
py-gitleaks scan ./src --config ./gitleaks.toml --json
```

## What py-gitleaks Does

`py-gitleaks` is a pure-Python port of Gitleaks' secret-detection and redaction engine. It removes the need to download platform-specific Go binaries or spawn subprocesses while preserving parity with Gitleaks `v8.30.1`.

- **Compiled detection engine (`src/py_gitleaks/engine.py`)**: Evaluates 222 upstream rules (221 content rules plus the path-only `pkcs12-file` rule) with O(n) keyword prefiltering, entropy gating, inline `gitleaks:allow` suppression, binary-file skipping, and recursive base64/percent/hex/Unicode decoding.
- **Custom TOML configuration (`src/py_gitleaks/config_loader.py`)**: Loads standard Gitleaks TOML files via stdlib `tomllib`, supporting `[extend] useDefault = true`, `path`, `disabledRules`, custom `[[rules]]`, and custom allowlists.
- **CLI entrypoint (`src/py_gitleaks/cli.py`)**: Exposes `py-gitleaks` (and `python -m py_gitleaks`) with `scan` and `redact` subcommands emitting Gitleaks-compatible redacted JSON by default.

## Core Concepts

- **`Scanner`**: Stateful compiled engine created with `create_scanner()` that prebuilds the keyword automaton and rule regexes once for repeated scans.
- **`Finding`**: Immutable match record containing `rule_id`, 1-indexed line/column coordinates, character offsets, `entropy`, `fingerprint`, and `to_gitleaks_dict(redact=True)` for safe JSON reporting.
- **`CompiledCatalog`**: Immutable rule and allowlist set, either the built-in `DEFAULT_CATALOG` (`v8.30.1`) or an extended catalog returned by `load_toml_config()`.
- **`RegexAdapter`**: Pluggable regex compilation protocol defaulting to stdlib `re` (ASCII semantics) so callers can swap in alternative engines such as `google-re2` without adding a hard dependency.
- **`AhoCorasick`**: Pure-Python multi-pattern substring matcher used for both keyword prefiltering and stopword allowlists so regexes never run on benign text without matching keywords.

## Go Deeper

- [docs/references/cli-and-api.md](docs/references/cli-and-api.md): Complete CLI flags, Python API signatures, `Finding` fields, and custom TOML extension schema.
- [docs/references/development-and-releases.md](docs/references/development-and-releases.md): Rule compilation, local quality gates (`checks/run.sh`), ReDoS and differential parity testing, and PyPI release workflow.
- [CHANGELOG.md](CHANGELOG.md): Release history.
- [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): MIT license and upstream Gitleaks `v8.30.1` attribution.
