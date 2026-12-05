"""Text and JSON reports. The wording never calls a skill safe."""
from __future__ import annotations

import json
from collections import Counter

from .rules import SEVERITIES
from .scanner import ScanResult

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
LEVEL_COLORS = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "NOTHING FLAGGED": "\033[32m"}
RESET, BOLD = "\033[0m", "\033[1m"

LIMITS = (
    "Limits: this tool matches known risky patterns in text. It cannot read intent, cannot see what a "
    "downloaded link will contain later, and cannot inspect binary files. No result here proves a skill is safe. "
    "Read the skill yourself before you trust it."
)
SUMMARY = {
    "CRITICAL": "Do not use this skill unless you have read and understood every flagged line.",
    "HIGH": "Serious patterns found. Read every flagged line before using this skill.",
    "MEDIUM": "Some patterns need a human look before you use this skill.",
    "LOW": "Minor patterns found. Check them, then decide.",
    "NOTHING FLAGGED": "No known risk patterns were found. This does not mean the skill is safe.",
}


def render_text(res: ScanResult, color: bool = False, min_severity: str = "low", verbose: bool = False) -> str:
    def c(code, s):
        return f"{code}{s}{RESET}" if color else s

    floor = SEVERITIES.index(min_severity)
    shown = [f for f in res.findings if SEVERITIES.index(f.severity) >= floor]
    counts = Counter(f.severity for f in res.findings)
    out = [c(BOLD, "Skill Safety Scanner"), f"Scanned: {res.root}", f"Files read: {res.files_scanned}", ""]
    out.append("Risk level: " + c(LEVEL_COLORS[res.level], res.level))
    out.append(SUMMARY[res.level])
    out.append("Findings: " + ", ".join(f"{counts.get(s, 0)} {s}" for s in reversed(SEVERITIES)))
    out.append("")
    for sev in reversed(SEVERITIES):
        group = [f for f in shown if f.severity == sev and (verbose or f.rule_id != "LK000")]
        if not group:
            continue
        out.append(c(COLORS[sev], f"{sev.upper()} ({len(group)})"))
        for f in group:
            loc = f.file + (f":{f.line}" if f.line else "")
            out.append(f"  [{f.rule_id}] {loc}")
            out.append(f"      {f.message}")
            if f.snippet:
                out.append(f"      > {f.snippet}")
        out.append("")
    if res.domains:
        out.append("External domains mentioned (a list, not a verdict on any of them):")
        for d, n in sorted(res.domains.items(), key=lambda kv: (-kv[1], kv[0])):
            out.append(f"  {d}  ({n})")
        out.append("")
    for n in res.notes:
        out.append("Note: " + n)
    for s in res.files_skipped:
        out.append("Not scanned: " + s)
    out.append(LIMITS)
    return "\n".join(out) + "\n"


def render_json(res: ScanResult) -> str:
    return json.dumps({
        "root": res.root, "risk_level": res.level, "files_scanned": res.files_scanned,
        "files_skipped": res.files_skipped, "domains": res.domains, "notes": res.notes,
        "findings": [f.to_dict() for f in res.findings], "limits": LIMITS,
        "disclaimer": "No result proves a skill is safe.",
    }, indent=2)
