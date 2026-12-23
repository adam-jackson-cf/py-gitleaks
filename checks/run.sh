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

echo "[gitleaks-py] Checking generated rule catalog freshness..."
uv run python scripts/compile_rules.py --check

echo "[gitleaks-py] Running ruff lint..."
uv run ruff check

echo "[gitleaks-py] Running mypy --strict..."
uv run mypy src scripts tests

echo "[gitleaks-py] Running pytest suite (tier=${TIER})..."
if [[ "${TIER}" == "edit" ]]; then
  uv run pytest tests/test_engine.py tests/test_gitleaks_parity.py -k "not real_repo"
else
  uv run pytest -v
fi

if [[ "${TIER}" == "commit" || "${TIER}" == "ci" ]]; then
  echo "[gitleaks-py] Building pure-Python wheel and running isolated --no-deps smoke test..."
  TMP_DIST="$(mktemp -d)"
  TMP_VENV="$(mktemp -d)"
  trap 'rm -rf "${TMP_DIST}" "${TMP_VENV}"' EXIT

  uv build --wheel --out-dir "${TMP_DIST}"
  WHEEL_PATH="$(ls "${TMP_DIST}"/gitleaks_py-*.whl | head -n 1)"

  uv venv --no-project --seed "${TMP_VENV}" >/dev/null 2>&1 || uv venv --no-project "${TMP_VENV}" >/dev/null 2>&1
  uv pip install --python "${TMP_VENV}/bin/python" --no-deps "${WHEEL_PATH}" >/dev/null

  "${TMP_VENV}/bin/python" - <<'PY'
import tempfile
from pathlib import Path
import gitleaks_py
from gitleaks_py import create_scanner, redact, scan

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
    f"Zero-dep wheel smoke passed: gitleaks_py v{gitleaks_py.__version__} "
    f"({len(gitleaks_py.DEFAULT_CATALOG.rules)} rules, gitleaks baseline v{gitleaks_py.DEFAULT_CATALOG.gitleaks_version})"
)
PY
fi

echo "[gitleaks-py] All checks passed (tier=${TIER})."
