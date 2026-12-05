#!/bin/sh
# Builds the browser version: the same Python package, plus the page and sample skills.
set -e
rm -rf dist && mkdir -p dist/skill_safety_scanner
cp web/index.html web/app.js dist/
cp skill_safety_scanner/__init__.py skill_safety_scanner/rules.py skill_safety_scanner/scanner.py skill_safety_scanner/report.py skill_safety_scanner/cli.py dist/skill_safety_scanner/
python3 - <<'PY'
import json, pathlib
out = {}
for key, d in (("safe", "samples/safe-skill"), ("bad", "samples/malicious-skill")):
    root = pathlib.Path(d)
    out[key] = {p.relative_to(root).as_posix(): p.read_text("utf-8") for p in sorted(root.rglob("*")) if p.is_file()}
pathlib.Path("dist/samples.js").write_text("const SAMPLES = " + json.dumps(out) + ";\n")
PY
echo built dist/
