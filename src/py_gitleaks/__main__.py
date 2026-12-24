"""Support ``python -m py_gitleaks`` execution."""

from __future__ import annotations

from py_gitleaks.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
