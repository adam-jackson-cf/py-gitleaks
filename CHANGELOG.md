# Changelog

All notable changes to `py-gitleaks` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-28

### Fixed
- `translate_re2_to_python()` now translates unanchored `$` without `(?m)` to `\Z` (preventing trailing-newline mismatches such as `sidekiq-sensitive-url` on single-line files ending with `\n`) and folds cross-case ASCII ranges (e.g. `[A-_]`, `[Z-a]`) and hex/Unicode letter escapes (e.g. `\x61`, `[\x61-\x63]`) under manual case-insensitive mode.
- Secret extraction on matches with trimmed leading or trailing newlines now re-runs group capture on the trimmed match (matching Gitleaks `8.30.1` `detect/detect.go`), preventing captured newlines from leaking into `Finding.secret`.
- `LinearCurlRegex` and `apply_redos_hardening()` now reject top-level alternations and non-ASCII literals/ranges (`>= 128`) so custom curl rule overrides fall back cleanly to standard regex compilation.

## [0.2.1] - 2026-12-28

### Fixed
- Leading-newline regex matches (such as `azure-ad-client-secret`) now advance `start_offset`/`end_offset` past trimmed leading newlines, preventing previous-line bleed into `Finding.line`, `gitleaks:allow`, `regexTarget = "line"` allowlists, and `redact()` while preserving exact Gitleaks `8.30.1` column coordinates.
- `exposure_kind_for_rule()` now classifies `bearer-auth-token` (and other `bearer` / `auth-header` rule IDs) as `"auth_header"`.
- `translate_re2_to_python()` now preserves bare and scoped `(?m)`, `(?s)`, and `(?U)` flags, catches combined bare negations (`(?-is)`, `(?s-i)`, `(?m-i)`), and handles negated character classes starting with `]` (`[^]...]`).
- `hoist_leading_word_prefix()` no longer applies the built-in `generic-api-key` lookahead to custom overrides or hoists prefixes across top-level alternations (also fixing `atlassian-api-token`), and custom `curl-auth-header`/`curl-auth-user` overrides fall back cleanly to standard regex compilation when they do not match the built-in curl shape.

## [0.2.0] - 2026-12-27

### Added
- Public `scan_dir()` and scanner directory methods with nested `.gitignore` rules, fingerprint ignores, baseline reports, rule selection, and explicit decimal-megabyte file limits.
- Configuration discovery: explicit path, `GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML`, source `.gitleaks.toml`, then built-in rules.
- Recursive base64, percent, hex, and Unicode decoding up to the selected depth (default five passes).
- Portable live Gitleaks `8.30.1` oracle coverage for allowlist conditions and targets, inherited rule overrides, decoding, secret groups, baseline/ignore handling, and custom bearer/connection-string rules.

### Fixed
- Partial rule overrides preserve inherited detection fields and append keywords, tags, and allowlists.
- `targetRules` scopes global allowlists; commit criteria remain part of `AND` conditions; minimum-version syntax is validated.
- Reports preserve upstream match coordinates, decoded metadata, and generic-rule precedence.
- Text scans no longer silently stop at 256,000 characters; explicit character limits raise instead of returning incomplete results.
- Minified-line decoding no longer retries a whole percent-encoded line at every character.
- Oracle assertions reject extra findings and compare report fields and multiplicity, with a float32 entropy tolerance.

## [0.1.0] - 2026-12-24

### Added
- Zero-dependency Python 3.12+ port of Gitleaks `v8.30.1` (`222` compiled rules: `221` content rules + `1` path-only `pkcs12-file` rule) compiled from vendored `config/gitleaks.toml`.
- Pure-Python O(n) Aho-Corasick keyword prefilter and stopword allowlist automaton (`py_gitleaks.AhoCorasick`).
- Exact Shannon entropy gating (`py_gitleaks.shannon_entropy`) and full `OR`/`AND` global and per-rule allowlist evaluation (`paths`, `regexTarget` `secret`/`match`/`line`, `stopwords`).
- Runtime Gitleaks TOML configuration loader (`load_toml_config` / `load_config`) supporting `[extend] useDefault = true`, `path`, `disabledRules`, custom `[[rules]]`, and custom allowlists via stdlib `tomllib`.
- Bounded base64 and URL percent-decoding pass with exact span mapping and span-preserving redaction (`redact()`).
- Compile-time ReDoS hardening and leading-prefix hoisting (`<8 ms` worst-case on 100 KB adversarial inputs across all 221 rules).
- Pluggable `RegexAdapter` protocol with default stdlib `re` ASCII adapter.
- Zero-dependency CLI (`py-gitleaks` and `python -m py_gitleaks`) with `scan` and `redact` subcommands, Gitleaks-compatible redacted JSON reports, and custom TOML config support.
- Differential parity harness verified against `gitleaks v8.30.1` (0 mismatches across 72 scenarios and real-repo scans).
