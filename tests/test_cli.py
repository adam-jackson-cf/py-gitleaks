"""Unit tests for the zero-dependency ``py-gitleaks`` CLI and ``python -m py_gitleaks``."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

from py_gitleaks import __version__
from py_gitleaks.cli import main

_SYN_GH_PAT = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def test_cli_scan_stdin_text_and_json_redacted_by_default() -> None:
    stdout = io.StringIO()
    stderr = io.StringIO()
    rc = main(
        ["scan", "--json"],
        stdin=io.StringIO(f"export GITHUB_TOKEN={_SYN_GH_PAT}\n"),
        stdout=stdout,
        stderr=stderr,
    )
    assert rc == 1
    assert stderr.getvalue() == ""
    data = json.loads(stdout.getvalue())
    assert len(data) == 1
    assert data[0]["RuleID"] == "github-pat"
    assert data[0]["StartLine"] == 1
    assert data[0]["Secret"] == "REDACTED"
    assert _SYN_GH_PAT not in data[0]["Match"]


def test_cli_scan_no_redact_and_custom_exit_code() -> None:
    stdout = io.StringIO()
    rc = main(
        ["scan", "--json", "--no-redact", "--exit-code", "0"],
        stdin=io.StringIO(f"GH={_SYN_GH_PAT}\n"),
        stdout=stdout,
        stderr=io.StringIO(),
    )
    assert rc == 0
    data = json.loads(stdout.getvalue())
    assert data[0]["Secret"] == _SYN_GH_PAT


def test_cli_scan_directory_custom_config_and_report_path(tmp_path: Path) -> None:
    src = tmp_path / "repo"
    (src / ".git").mkdir(parents=True)
    (src / "app.py").write_text("TOKEN = 'acme_K9mP2xL7qR4vT8wZ1bN5'\n", encoding="utf-8")
    (src / ".git" / "ignored.txt").write_text(f"GH={_SYN_GH_PAT}\n", encoding="utf-8")

    cfg = tmp_path / "custom.toml"
    cfg.write_text(
        """
[extend]
useDefault = true

[[rules]]
id = "acme-token"
description = "Acme Token"
regex = '''acme_[A-Za-z0-9]{20}'''
keywords = ["acme_"]
""",
        encoding="utf-8",
    )
    report = tmp_path / "out" / "report.json"

    stdout = io.StringIO()
    stderr = io.StringIO()
    rc = main(
        [
            "scan",
            str(src),
            "--config",
            str(cfg),
            "--json",
            "--report-path",
            str(report),
        ],
        stdout=stdout,
        stderr=stderr,
    )
    assert rc == 1
    assert stdout.getvalue() == ""
    assert stderr.getvalue() == ""
    items = json.loads(report.read_text(encoding="utf-8"))
    assert len(items) == 1
    assert items[0]["RuleID"] == "acme-token"
    assert items[0]["File"] == "app.py"


def test_cli_scan_clean_and_missing_path() -> None:
    stdout = io.StringIO()
    rc = main(
        ["scan"],
        stdin=io.StringIO("x = 1 + 2\n"),
        stdout=stdout,
        stderr=io.StringIO(),
    )
    assert rc == 0
    assert stdout.getvalue() == ""

    stderr = io.StringIO()
    rc_missing = main(
        ["scan", "/nonexistent/path/for/py_gitleaks_test"],
        stdout=io.StringIO(),
        stderr=stderr,
    )
    assert rc_missing == 2
    assert "Path not found" in stderr.getvalue()


def test_cli_redact_stdin_and_file(tmp_path: Path) -> None:
    stdout = io.StringIO()
    rc = main(
        ["redact", "--replacement", "<MASKED>"],
        stdin=io.StringIO(f'export GH="{_SYN_GH_PAT}"\n'),
        stdout=stdout,
        stderr=io.StringIO(),
    )
    assert rc == 0
    assert stdout.getvalue() == 'export GH="<MASKED>"\n'

    target = tmp_path / "sample.txt"
    target.write_text(f"GH={_SYN_GH_PAT}\n", encoding="utf-8")
    stdout_file = io.StringIO()
    rc_file = main(["redact", str(target)], stdout=stdout_file, stderr=io.StringIO())
    assert rc_file == 0
    assert stdout_file.getvalue() == "GH=[REDACTED]\n"


def test_python_module_entrypoint_version() -> None:
    res = subprocess.run(
        [sys.executable, "-m", "py_gitleaks", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0
    assert f"py-gitleaks {__version__}" in res.stdout
