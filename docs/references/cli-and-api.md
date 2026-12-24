# CLI, Python API, and TOML Configuration Reference

Use this catalog when you need exact CLI flags, Python entrypoints, `Finding` fields, or Gitleaks TOML extension keys without reading source files.

## CLI Commands and Flags

| Item | What it means | When to use it | Evidence source |
| --- | --- | --- | --- |
| `py-gitleaks scan [PATHS ...]` | Scan files, directories, or stdin (`-` or omitted) for secrets | Local or CI secret scanning | `src/py_gitleaks/cli.py` |
| `py-gitleaks redact [PATH]` | Replace detected secrets in a file or stdin (`-`) and write to stdout | Log, transcript, or payload scrubbing | `src/py_gitleaks/cli.py` |
| `py-gitleaks --version` | Print installed version and Gitleaks rule baseline (`v8.30.1`) | Verify install or provenance | `src/py_gitleaks/cli.py` |
| `python -m py_gitleaks ...` | Module invocation equivalent to `py-gitleaks` | Environments without `PATH` script shims | `src/py_gitleaks/__main__.py` |
| `-c, --config PATH` | Load a Gitleaks TOML config (`[extend]` supported) | Add custom rules or disable defaults | `src/py_gitleaks/cli.py` |
| `--json` | Emit findings as a Gitleaks-compatible JSON array (`scan`) | Machine-readable reports and integrations | `src/py_gitleaks/cli.py` |
| `--no-redact` | Emit raw secret values instead of `"REDACTED"` (`scan`) | Explicit debugging only | `src/py_gitleaks/cli.py` |
| `--report-path PATH` | Write `scan` output to a file instead of stdout | Capture artifacts in pipelines | `src/py_gitleaks/cli.py` |
| `--decode-depth INT` | Depth of base64/percent decoding (`0` disables; default `1`) | Tune encoded-secret detection | `src/py_gitleaks/cli.py` |
| `--ignore-gitleaks-allow` | Ignore inline `gitleaks:allow` comments | Audit suppressed lines | `src/py_gitleaks/cli.py` |
| `--exit-code INT` | Exit status when findings are present (default `1`) | Non-blocking report-only runs (`--exit-code 0`) | `src/py_gitleaks/cli.py` |
| `--replacement TEXT` | Replacement token for `redact` (default `"[REDACTED]"`) | Custom masking formats | `src/py_gitleaks/cli.py` |

## Python Public API

| Item | What it means | When to use it | Evidence source |
| --- | --- | --- | --- |
| `scan(text, ...)` | Scan text with the cached default `v8.30.1` scanner | One-off in-memory scans | `src/py_gitleaks/engine.py` |
| `redact(text, ...)` | Return `RedactResult(text, findings, redacted)` | Span-preserving secret redaction | `src/py_gitleaks/engine.py` |
| `scan_file(path, ...)` | Scan one file (skips binary NUL files, runs path-only rules) | Single-file scanning | `src/py_gitleaks/engine.py` |
| `scan_files(paths, root=...)` | Scan multiple files with POSIX paths relative to `root` | Scoped repository scanning | `src/py_gitleaks/engine.py` |
| `create_scanner(config=..., config_path=...)` | Build a reusable compiled `Scanner` | Custom TOML configs, `filter_finding`, or custom `RegexAdapter` | `src/py_gitleaks/engine.py` |
| `load_toml_config(path)` / `load_config(path)` | Compile a TOML file into a `CompiledCatalog` | Inspect or share compiled catalogs | `src/py_gitleaks/config_loader.py` |
| `load_toml_config_text(toml_text)` | Compile a TOML string into a `CompiledCatalog` | In-memory or dynamic configs | `src/py_gitleaks/config_loader.py` |
| `Finding.to_gitleaks_dict(redact=True)` | Serialize to Gitleaks JSON keys (`RuleID`, `StartLine`, `File`, `Entropy`, `Fingerprint`, redacted `Secret`/`Match`) | Drop-in Gitleaks JSON consumers | `src/py_gitleaks/types.py` |

## Supported Gitleaks TOML Keys

| Item | What it means | When to use it | Evidence source |
| --- | --- | --- | --- |
| `[extend] useDefault = true` | Merge custom rules/allowlists on top of `DEFAULT_CATALOG` | Extend upstream Gitleaks rules | `src/py_gitleaks/config_loader.py` |
| `[extend] path = "..."` | Extend another TOML file relative to the config directory | Layered team/project configs | `src/py_gitleaks/config_loader.py` |
| `[extend] disabledRules = [...]` | Remove listed rule IDs from the merged catalog | Suppress noisy upstream rules | `src/py_gitleaks/config_loader.py` |
| `[[rules]]` | Define `id`, `description`, `regex`, `path`, `entropy`, `secretGroup`, `keywords` | Add or override rules by `id` | `src/py_gitleaks/config_loader.py` |
| `[allowlist]` / `[[rules.allowlists]]` | Configure `condition` (`OR`/`AND`), `regexTarget` (`secret`/`match`/`line`), `paths`, `regexes`, `stopwords` | Suppress known false positives | `src/py_gitleaks/allowlist.py` |

## Notes

- Directory scans in `py-gitleaks scan` skip `.git`, `.hg`, `.svn`, `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, and `node_modules` by default (`src/py_gitleaks/cli.py`).
- Binary files (NUL byte detected in the first 8,192 bytes) skip content regexes while still evaluating path-only rules such as `pkcs12-file` (`src/py_gitleaks/engine.py`).
- `Finding.to_gitleaks_dict()` redacts `Secret` and `Match` by default (`redact=True`).
