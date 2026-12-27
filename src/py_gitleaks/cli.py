"""Zero-dependency CLI entrypoint for ``py-gitleaks`` (``python -m py_gitleaks``)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from py_gitleaks import __version__
from py_gitleaks.directory import (
    create_directory_scanner,
    filter_report_findings,
    scan_paths,
)
from py_gitleaks.rules_generated import DEFAULT_CATALOG
from py_gitleaks.types import Finding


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
        default=5,
        help="Encoded segment decode depth (0 disables base64/percent decoding; default: 5).",
    )
    scan_parser.add_argument(
        "--ignore-gitleaks-allow",
        action="store_true",
        help="Report findings even on lines containing 'gitleaks:allow'.",
    )
    scan_parser.add_argument(
        "--enable-rule", action="append", default=[], metavar="ID",
        help="Only enable these rule IDs (repeatable or comma-separated).",
    )
    scan_parser.add_argument(
        "-b", "--baseline-path", type=Path, default=None,
        help="Ignore unchanged findings from a Gitleaks JSON report.",
    )
    scan_parser.add_argument(
        "--max-target-megabytes", type=int, default=0,
        help="Skip files larger than this decimal MB size (0 means unlimited).",
    )
    scan_parser.add_argument(
        "-i", "--gitleaks-ignore-path", type=Path, default=None,
        help="Fingerprint ignore file or directory (default: source .gitleaksignore).",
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
        default=5,
        help="Encoded segment decode depth (default: 5).",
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
    paths: list[str] = list(args.paths)
    if args.max_target_megabytes < 0:
        raise ValueError("--max-target-megabytes must be non-negative")
    scanner = create_directory_scanner(
        paths[0] if paths and paths != ["-"] else None,
        config_path=args.config,
        enable_rules=tuple(rule for arg in args.enable_rule for rule in arg.split(",") if rule),
        decode_depth=args.decode_depth,
        ignore_gitleaks_allow=args.ignore_gitleaks_allow,
    )
    findings: list[Finding]
    if not paths or paths == ["-"]:
        findings = filter_report_findings(
            scanner.scan(stdin.read(), file_path="<stdin>", max_input_chars=0),
            baseline_path=args.baseline_path,
            gitleaks_ignore_path=args.gitleaks_ignore_path,
        )
    else:
        findings = scan_paths(
            paths, scanner=scanner, baseline_path=args.baseline_path,
            max_target_megabytes=args.max_target_megabytes,
            gitleaks_ignore_path=args.gitleaks_ignore_path,
        )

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
    scanner = create_directory_scanner(
        None if args.path == "-" else args.path,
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

    try:
        if args.command == "scan":
            return _cmd_scan(args, stdin=in_stream, stdout=out_stream, stderr=err_stream)
        if args.command == "redact":
            return _cmd_redact(args, stdin=in_stream, stdout=out_stream, stderr=err_stream)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=err_stream)
        return 2
    parser.error(f"Unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
