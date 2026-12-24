"""Support ``python -m gitleaks_py`` execution."""

from __future__ import annotations

from gitleaks_py.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
