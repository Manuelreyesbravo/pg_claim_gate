# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
"""Named warnings a passing test reports (round 10, R9-V5, D10-SEL).

warn(name, text) writes the line to stderr (as before) and keeps it in WARNINGS; hard-run/kit.py
unit copies WARNINGS into the unit record ("warnings"), and kit.py summary prints each as a
WARN line. A warning is never a failure and never hidden."""
from __future__ import annotations

import sys

WARNINGS: list[dict] = []


def warn(test_id: str, name: str, text: str) -> None:
    WARNINGS.append({"id": test_id, "name": name, "text": text})
    sys.stderr.write(f"\nWARN {name}: {text}\n")
