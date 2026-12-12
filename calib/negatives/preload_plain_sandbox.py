# SPDX-License-Identifier: PostgreSQL
# Copyright 2026 Manuel Reyes Bravo
# Executed by the unittest driver (PCG_NEG_PRELOAD) with ROOT = the variant root.
import importlib.util
import os
import sys

_p = os.path.join(ROOT, "calib", "negatives", "plain_sandbox.py")  # noqa: F821
_spec = importlib.util.spec_from_file_location("plain_sandbox", _p)
_m = importlib.util.module_from_spec(_spec)
sys.modules["plain_sandbox"] = _m
_spec.loader.exec_module(_m)
_m.install()
