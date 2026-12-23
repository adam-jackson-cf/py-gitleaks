"""Zero-dependency Python 3.12+ port of Gitleaks secret detection and redaction engine."""

from __future__ import annotations

from gitleaks_py.aho_corasick import AhoCorasick
from gitleaks_py.config_loader import load_config, load_toml_config, load_toml_config_text
from gitleaks_py.decode import DecodedSegment, extract_decoded_segments
from gitleaks_py.engine import create_scanner, redact, scan, scan_file, scan_files
from gitleaks_py.entropy import shannon_entropy
from gitleaks_py.re2_compat import apply_redos_hardening, translate_re2_to_python
from gitleaks_py.rules_generated import DEFAULT_CATALOG
from gitleaks_py.types import (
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

__version__ = "0.1.0"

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
    "scan_file",
    "scan_files",
    "shannon_entropy",
    "translate_re2_to_python",
]
