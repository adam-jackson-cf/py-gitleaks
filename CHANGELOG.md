# Changelog

All notable changes to `py-gitleaks` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
