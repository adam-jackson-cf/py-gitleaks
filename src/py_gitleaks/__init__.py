"""Zero-dependency Python 3.12+ port of Gitleaks secret detection and redaction engine."""

from __future__ import annotations

from py_gitleaks.aho_corasick import AhoCorasick
from py_gitleaks.config_loader import load_config, load_toml_config, load_toml_config_text
from py_gitleaks.decode import DecodedSegment, extract_decoded_segments
from py_gitleaks.directory import scan_dir
from py_gitleaks.engine import create_scanner, redact, scan, scan_file, scan_files
from py_gitleaks.entropy import shannon_entropy
from py_gitleaks.re2_compat import apply_redos_hardening, translate_re2_to_python
from py_gitleaks.rules_generated import DEFAULT_CATALOG
from py_gitleaks.types import (
    PYTHON_REGEX_ADAPTER,
    AllowlistCondition,
    CompiledAllowlist,
    CompiledCatalog,
    CompiledPattern,
    CompiledRegex,
    CompiledRule,
    DecodeKind,
    ExposureKind,
    Finding,
    PythonRegexAdapter,
    RedactResult,
    RegexAdapter,
    RegexMatch,
    RegexTarget,
    Scanner,
    ScannerConfig,
    exposure_kind_for_rule,
)

__version__ = "0.2.1"

__all__ = [
    "DEFAULT_CATALOG",
    "PYTHON_REGEX_ADAPTER",
    "AhoCorasick",
    "AllowlistCondition",
    "CompiledAllowlist",
    "CompiledCatalog",
    "CompiledPattern",
    "CompiledRegex",
    "CompiledRule",
    "DecodeKind",
    "DecodedSegment",
    "ExposureKind",
    "Finding",
    "PythonRegexAdapter",
    "RedactResult",
    "RegexAdapter",
    "RegexMatch",
    "RegexTarget",
    "Scanner",
    "ScannerConfig",
    "__version__",
    "apply_redos_hardening",
    "create_scanner",
    "exposure_kind_for_rule",
    "extract_decoded_segments",
    "load_config",
    "load_toml_config",
    "load_toml_config_text",
    "redact",
    "scan",
    "scan_dir",
    "scan_file",
    "scan_files",
    "shannon_entropy",
    "translate_re2_to_python",
]
