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
| `--decode-depth INT` | Recursive base64/percent/hex/Unicode decoding (`0` disables; default `5`) | Tune encoded-secret detection | `src/py_gitleaks/cli.py` |
| `--enable-rule ID` | Enable only selected rule IDs; repeat or comma-separate IDs | Narrow scans before rule precedence applies | `src/py_gitleaks/cli.py` |
| `--baseline-path PATH` | Exclude unchanged findings from an unredacted Gitleaks JSON report | Incremental scans | `src/py_gitleaks/directory.py` |
| `--gitleaks-ignore-path PATH` | Read fingerprint ignores from this file or directory | Override source `.gitleaksignore` | `src/py_gitleaks/directory.py` |
| `--max-target-megabytes INT` | Skip entire files above the decimal MB limit (`0` means unlimited) | Bound directory inputs explicitly | `src/py_gitleaks/directory.py` |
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
| `scan_dir(path, ...)` / `scanner.scan_dir(path, ...)` | Scan a directory with nested Git ignores, baselines, fingerprint ignores, rule selection, and size limits | Repository scanning without subprocesses | `src/py_gitleaks/directory.py` |
| `create_scanner(config=..., config_path=...)` | Build a reusable compiled `Scanner` | Custom TOML configs, `filter_finding`, or custom `RegexAdapter` | `src/py_gitleaks/engine.py` |
| `load_toml_config(path)` / `load_config(path)` | Compile a TOML file into a `CompiledCatalog` | Inspect or share compiled catalogs | `src/py_gitleaks/config_loader.py` |
| `load_toml_config_text(toml_text)` | Compile a TOML string into a `CompiledCatalog` | In-memory or dynamic configs | `src/py_gitleaks/config_loader.py` |
| `Finding.to_gitleaks_dict(redact=True)` | Serialize to Gitleaks JSON keys (`RuleID`, `StartLine`, `File`, `Entropy`, `Fingerprint`, redacted `Secret`/`Match`) | Drop-in Gitleaks JSON consumers | `src/py_gitleaks/types.py` |

## Supported Gitleaks TOML Keys

| Item | What it means | When to use it | Evidence source |
| --- | --- | --- | --- |
| `[extend] useDefault = true` | Merge custom rules/allowlists on top of `DEFAULT_CATALOG` | Extend upstream Gitleaks rules | `src/py_gitleaks/config_loader.py` |
| `[extend] path = "..."` | Extend another TOML file relative to the working directory, up to two extension edges | Layered team/project configs matching Gitleaks | `src/py_gitleaks/config_loader.py` |
| `[extend] disabledRules = [...]` | Remove listed rule IDs from the merged catalog | Suppress noisy upstream rules | `src/py_gitleaks/config_loader.py` |
| `[[rules]]` | Define `id`, `description`, `regex`, `path`, `entropy`, `secretGroup`, `keywords`, `tags`; partial overrides preserve inherited fields | Add or override rules by `id` | `src/py_gitleaks/config_loader.py` |
| `[allowlist]` / `[[rules.allowlists]]` | Configure `condition` (`OR`/`AND`), `regexTarget` (`secret`/`match`/`line`), `paths`, `regexes`, `stopwords`, `commits` | Suppress known false positives | `src/py_gitleaks/allowlist.py` |
| `[[allowlists]] targetRules = [...]` | Attach the allowlist only to named rules | Rule-scoped false-positive suppression | `src/py_gitleaks/config_loader.py` |
| `minVersion` | Validate version syntax; newer minimums remain loadable, matching Gitleaks 8.30.1 | Declare configuration compatibility | `src/py_gitleaks/config_loader.py` |

## Notes

- Directory scans honor nested `.gitignore` files and negation, and skip `.git` and symlinks. Unignored dependency directories are scanned. Gitignore support is an intentional addition beyond Gitleaks 8.30.1 `dir`.
- Discovery precedence is explicit config, `GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML`, source `.gitleaks.toml`, then built-in defaults. Reusable scanners keep their resolved catalog.
- Directory paths and fingerprints are source-relative. Baselines must use matching paths and unredacted values; redacted reports do not suppress unredacted findings.
- Global path allowlists prune directory inputs before their conditions run, matching the Gitleaks 8.30.1 directory source; use rule-scoped allowlists for path-and-content conjunctions.
- Text scans are unlimited by default; explicit `max_input_chars` limits raise on oversized inputs instead of silently truncating.
- Report columns match upstream UTF-8 byte coordinates, including its preceding-newline convention. Offsets used for redaction remain Python character offsets.
- Binary files (NUL byte detected in the first 8,192 bytes) skip content regexes while still evaluating path-only rules such as `pkcs12-file` (`src/py_gitleaks/engine.py`).
- `Finding.to_gitleaks_dict()` redacts `Secret` and `Match` by default (`redact=True`).
