from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .report import render_json, render_text
from .rules import SEVERITIES
from .scanner import MAX_BYTES, MAX_FILES, scan_path

LEVELS = ["low", "medium", "high", "critical"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="skill-safety-scan", description="Scan an AI skill folder or file for risky patterns. It never runs the skill. No result proves a skill is safe.")
    ap.add_argument("paths", nargs="+", help="skill folder or file (SKILL.md)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="low", help="hide findings below this level in the text report (default: low)")
    ap.add_argument("--verbose", action="store_true", help="also list every external link")
    ap.add_argument("--fail-on", choices=LEVELS, default=None, help="exit with code 1 when a finding at this level or higher exists")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--color", action="store_true", help="force color even when output is piped")
    ap.add_argument("--max-files", type=int, default=MAX_FILES)
    ap.add_argument("--max-bytes", type=int, default=MAX_BYTES, help="skip files larger than this")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    color = not a.no_color and "NO_COLOR" not in os.environ and (a.color or sys.stdout.isatty())
    code = 0
    for p in a.paths:
        try:
            res = scan_path(p, a.max_files, a.max_bytes)
        except FileNotFoundError:
            print(f"Error: path not found: {p}", file=sys.stderr)
            return 2
        sys.stdout.write(render_json(res) + "\n" if a.json else render_text(res, color, a.min_severity, a.verbose))
        if a.fail_on and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(a.fail_on) for f in res.findings):
            code = 1
    return code
