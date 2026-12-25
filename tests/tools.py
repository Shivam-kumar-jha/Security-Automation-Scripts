"""Make the three tools importable: their folders have dashes, so Python can't do it directly."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for folder in ("nessus-parser", "siem-log-analyzer", "incident-response"):
    sys.path.insert(0, str(ROOT / folder))

import ir_triage  # noqa: E402,F401
import nessus_parser  # noqa: E402,F401
import siem_analyzer  # noqa: E402,F401
