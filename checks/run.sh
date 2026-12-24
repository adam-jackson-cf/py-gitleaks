#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

TIER="edit"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier)
      TIER="${2:-edit}"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

echo "[py-gitleaks] Checking generated rule catalog freshness..."
uv run python scripts/compile_rules.py --check

echo "[py-gitleaks] Running ruff lint..."
uv run ruff check

echo "[py-gitleaks] Running mypy --strict..."
uv run mypy src scripts tests

echo "[py-gitleaks] Running pytest suite (tier=${TIER})..."
if [[ "${TIER}" == "edit" ]]; then
  uv run pytest tests/test_engine.py tests/test_cli.py tests/test_gitleaks_parity.py -k "not real_repo"
else
  uv run pytest -v
fi

if [[ "${TIER}" == "commit" || "${TIER}" == "ci" ]]; then
  echo "[py-gitleaks] Building wheel + sdist and validating PyPI metadata (twine check --strict)..."
  TMP_DIST="$(mktemp -d)"
  TMP_VENV_WHL="$(mktemp -d)"
  TMP_VENV_SDIST="$(mktemp -d)"
  trap 'rm -rf "${TMP_DIST}" "${TMP_VENV_WHL}" "${TMP_VENV_SDIST}"' EXIT

  uv build --out-dir "${TMP_DIST}"
  uv run twine check --strict "${TMP_DIST}"/*

  echo "[py-gitleaks] Verifying wheel and sdist archive contents..."
  TMP_DIST="${TMP_DIST}" uv run python - <<'PY'
import os, tarfile, zipfile
from pathlib import Path

dist_dir = Path(os.environ["TMP_DIST"])
whl = next(dist_dir.glob("py_gitleaks-*.whl"))
with zipfile.ZipFile(whl) as zf:
    names = set(zf.namelist())
    assert "py_gitleaks/py.typed" in names, "Missing py.typed in wheel"
    assert any(n.endswith("licenses/LICENSE") for n in names), "Missing LICENSE in wheel"
    assert any(n.endswith("licenses/THIRD_PARTY_NOTICES.md") for n in names), "Missing THIRD_PARTY_NOTICES.md in wheel"
    assert any(n.endswith("licenses/config/GITLEAKS-LICENSE") for n in names), "Missing GITLEAKS-LICENSE in wheel"
    assert not any("HANDOFF.md" in n for n in names), "HANDOFF.md leaked into wheel"

sdist = next(dist_dir.glob("py_gitleaks-*.tar.gz"))
with tarfile.open(sdist, "r:gz") as tf:
    names = tf.getnames()
    assert any(n.endswith("/LICENSE") for n in names), "Missing LICENSE in sdist"
    assert any(n.endswith("/THIRD_PARTY_NOTICES.md") for n in names), "Missing THIRD_PARTY_NOTICES.md in sdist"
    assert any(n.endswith("/README.md") for n in names), "Missing README.md in sdist"
    assert any(n.endswith("/CHANGELOG.md") for n in names), "Missing CHANGELOG.md in sdist"
    assert any(n.endswith("/config/gitleaks.toml") for n in names), "Missing config/gitleaks.toml in sdist"
    assert not any("HANDOFF.md" in n for n in names), "HANDOFF.md leaked into sdist"
print("Archive verification passed:", whl.name, sdist.name)
PY

  WHEEL_PATH="$(ls "${TMP_DIST}"/py_gitleaks-*.whl | head -n 1)"
  SDIST_PATH="$(ls "${TMP_DIST}"/py_gitleaks-*.tar.gz | head -n 1)"

  echo "[py-gitleaks] Running isolated --no-deps wheel + CLI smoke test..."
  uv venv --no-project "${TMP_VENV_WHL}" >/dev/null 2>&1
  uv pip install --python "${TMP_VENV_WHL}/bin/python" --no-deps "${WHEEL_PATH}" >/dev/null

  "${TMP_VENV_WHL}/bin/py-gitleaks" --version
  "${TMP_VENV_WHL}/bin/python" - <<'PY'
import tempfile
from pathlib import Path
import py_gitleaks
from py_gitleaks import create_scanner, redact, scan

tok = "ghp_" + "K9mP2xL7qR4vT8wZ1bN5cF3jH6yD0sA4eU2W"
findings = scan(f"export GH_TOKEN={tok}\n", file_path="demo.sh")
assert len(findings) == 1, findings
assert findings[0].rule_id == "github-pat"
assert findings[0].start_line == 1
redacted_item = findings[0].to_gitleaks_dict()
assert redacted_item["Secret"] == "REDACTED"
assert tok not in redacted_item["Match"]

res = redact(f'GH="{tok}"')
assert res.redacted and res.text == 'GH="[REDACTED]"'

with tempfile.TemporaryDirectory() as td:
    cfg = Path(td) / "ext.toml"
    cfg.write_text(
        '[extend]\nuseDefault = true\n[[rules]]\nid = "smoke-rule"\n'
        'description = "Smoke"\nregex = "smoke_[A-Za-z0-9]{16}"\nkeywords = ["smoke_"]\n',
        encoding="utf-8",
    )
    sc = create_scanner(config_path=cfg)
    assert [f.rule_id for f in sc.scan("x = smoke_AbCdEf1234567890")] == ["smoke-rule"]
    assert [f.rule_id for f in sc.scan(f"y = {tok}")] == ["github-pat"]

print(
    f"Zero-dep wheel smoke passed: py-gitleaks v{py_gitleaks.__version__} "
    f"({len(py_gitleaks.DEFAULT_CATALOG.rules)} rules, gitleaks baseline v{py_gitleaks.DEFAULT_CATALOG.gitleaks_version})"
)
PY

  echo "[py-gitleaks] Running isolated --no-deps sdist build + CLI smoke test..."
  uv venv --no-project "${TMP_VENV_SDIST}" >/dev/null 2>&1
  uv pip install --python "${TMP_VENV_SDIST}/bin/python" --no-deps "${SDIST_PATH}" >/dev/null
  "${TMP_VENV_SDIST}/bin/py-gitleaks" --version
fi

echo "[py-gitleaks] All checks passed (tier=${TIER})."
