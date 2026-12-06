"""Module execution entrypoint for `python -m mcp_doctor`."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
