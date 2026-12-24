"""Zero-dependency CLI entrypoint for ``py-gitleaks`` (``python -m py_gitleaks``)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from py_gitleaks import __version__
from py_gitleaks.engine import create_scanner
from py_gitleaks.rules_generated import DEFAULT_CATALOG
from py_gitleaks.types import Finding

_DEFAULT_SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
})


def _collect_targets(paths: Sequence[str]) -> tuple[list[Path], Path | None]:
    files: list[Path] = []
    common_root: Path | None = None
    if len(paths) == 1:
        single = Path(paths[0])
        if single.is_dir():
            common_root = single.resolve()

    for raw in paths:
        target = Path(raw)
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for candidate in sorted(target.rglob("*")):
                if not candidate.is_file():
                    continue
                if any(part in _DEFAULT_SKIP_DIRS for part in candidate.parts):
                    continue
                files.append(candidate)
        else:
            raise FileNotFoundError(f"Path not found: {raw}")

    return files, common_root


def _format_text_findings(findings: Sequence[Finding], *, redact: bool) -> str:
    if not findings:
        return ""
    lines: list[str] = []
    for f in findings:
        location = f"{f.file_path or '<stdin>'}:{f.start_line}:{f.start_column}"
        secret_preview = "REDACTED" if redact else f.secret
        lines.append(f"{location} [{f.rule_id}] {f.description} (secret={secret_preview})")
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="py-gitleaks",
        description="Zero-dependency Python port of Gitleaks secret detection and redaction.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"py-gitleaks {__version__} (gitleaks rules baseline v{DEFAULT_CATALOG.gitleaks_version})",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan files, directories, or stdin for hardcoded secrets.",
    )
    scan_parser.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to scan (use '-' or omit to read stdin).",
    )
    scan_parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Path to a Gitleaks TOML configuration file (supports [extend] useDefault = true).",
    )
    scan_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output findings as a Gitleaks-compatible JSON array.",
    )
    scan_parser.add_argument(
        "--no-redact",
        action="store_true",
        help="Include unredacted secret values in output (redacted by default).",
    )
    scan_parser.add_argument(
        "--report-path",
        type=Path,
        default=None,
        help="Write scan output to a file instead of stdout.",
    )
    scan_parser.add_argument(
        "--decode-depth",
        type=int,
        default=1,
        help="Encoded segment decode depth (0 disables base64/percent decoding; default: 1).",
    )
    scan_parser.add_argument(
        "--ignore-gitleaks-allow",
        action="store_true",
        help="Report findings even on lines containing 'gitleaks:allow'.",
    )
    scan_parser.add_argument(
        "--exit-code",
        type=int,
        default=1,
        help="Exit code when one or more secrets are detected (default: 1).",
    )

    redact_parser = subparsers.add_parser(
        "redact",
        help="Redact detected secrets from a file or stdin and write to stdout.",
    )
    redact_parser.add_argument(
        "path",
        nargs="?",
        default="-",
        help="Input file path, or '-' to read stdin (default: '-').",
    )
    redact_parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Path to a Gitleaks TOML configuration file.",
    )
    redact_parser.add_argument(
        "--replacement",
        default="[REDACTED]",
        help="Replacement string for detected secrets (default: '[REDACTED]').",
    )
    redact_parser.add_argument(
        "--decode-depth",
        type=int,
        default=1,
        help="Encoded segment decode depth (default: 1).",
    )
    redact_parser.add_argument(
        "--ignore-gitleaks-allow",
        action="store_true",
        help="Redact secrets even on lines containing 'gitleaks:allow'.",
    )

    return parser


def _cmd_scan(
    args: argparse.Namespace,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    scanner = create_scanner(
        config_path=args.config,
        decode_depth=args.decode_depth,
        ignore_gitleaks_allow=args.ignore_gitleaks_allow,
    )

    paths: list[str] = list(args.paths)
    findings: list[Finding]
    if not paths or paths == ["-"]:
        content = stdin.read()
        findings = scanner.scan(content, file_path="<stdin>", max_input_chars=0)
    else:
        try:
            file_paths, root = _collect_targets(paths)
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=stderr)
            return 2
        findings = scanner.scan_files(file_paths, root=root)

    redact_output = not args.no_redact
    if args.as_json:
        payload = [f.to_gitleaks_dict(redact=redact_output) for f in findings]
        rendered = json.dumps(payload, indent=2) + "\n"
    else:
        rendered = _format_text_findings(findings, redact=redact_output)

    if args.report_path is not None:
        args.report_path.parent.mkdir(parents=True, exist_ok=True)
        args.report_path.write_text(rendered, encoding="utf-8")
    elif rendered:
        stdout.write(rendered)

    return int(args.exit_code) if findings else 0


def _cmd_redact(
    args: argparse.Namespace,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    scanner = create_scanner(
        config_path=args.config,
        decode_depth=args.decode_depth,
        ignore_gitleaks_allow=args.ignore_gitleaks_allow,
    )
    if args.path == "-":
        text = stdin.read()
        file_path: str | None = None
    else:
        target = Path(args.path)
        if not target.is_file():
            print(f"error: Path not found: {args.path}", file=stderr)
            return 2
        text = target.read_text(encoding="utf-8", errors="replace")
        file_path = target.as_posix()

    result = scanner.redact(
        text,
        replacement=args.replacement,
        file_path=file_path,
        max_input_chars=0,
    )
    stdout.write(result.text)
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entrypoint returning a POSIX exit code."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    if args.command == "scan":
        return _cmd_scan(args, stdin=in_stream, stdout=out_stream, stderr=err_stream)
    if args.command == "redact":
        return _cmd_redact(args, stdin=in_stream, stdout=out_stream, stderr=err_stream)
    parser.error(f"Unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
