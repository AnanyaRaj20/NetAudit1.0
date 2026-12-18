#!/usr/bin/env python3
"""One-command demo lab: starts the fake services on 127.0.0.1 and waits.

Run in terminal 1:  python scripts/demo_simulator.py
Run in terminal 2:  python -m netaudit scan --ports 1-10000   (with PYTHONPATH=src)
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from netaudit.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["lab"]))
