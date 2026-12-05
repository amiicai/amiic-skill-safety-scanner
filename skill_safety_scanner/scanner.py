"""Scans a skill folder or file. Reads text only. Nothing from the skill is ever executed or imported."""
from __future__ import annotations

import base64
import binascii
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .rules import HIDDEN_CHARS, RULES, SEVERITIES, URL_RE

MAX_FILES = 2000
MAX_BYTES = 1_000_000
MAX_LINE = 4000
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__"}
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".ts", ".rb", ".pl", ".php", ".vbs", ".lua"}
BINARY_RISKY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".jar", ".msi", ".scr", ".com", ".apk", ".pyc", ".wasm"}
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){12,}")
MIXED_RE = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03ff\u0400-\u04ff])\w+")
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    file: str
    line: int
    message: str
    snippet: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class ScanResult:
    root: str
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: List[str] = field(default_factory=list)
    domains: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    @property
    def level(self) -> str:
        return risk_level(self.findings)


def risk_level(findings: List[Finding]) -> str:
    sev = [f.severity for f in findings]
    if "critical" in sev:
        return "CRITICAL"
    if "high" in sev:
        return "HIGH"
    if "medium" in sev or sev.count("low") >= 5:
        return "MEDIUM"
    if "low" in sev:
        return "LOW"
    return "NOTHING FLAGGED"


def _snip(s: str, n: int = 140) -> str:
    s = s.strip()
    return s if len(s) <= n else s[: n - 3] + "..."


def _display(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = path
    return rel.as_posix() or path.name


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    return sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13)) / len(b)


class _Scan:
    def __init__(self, root: Path, max_files: int, max_bytes: int):
        self.root, self.max_files, self.max_bytes = root, max_files, max_bytes
        self.res = ScanResult(root=str(root))
        self._seen = set()

    def add(self, rule_id, category, severity, file, line, message, snippet=""):
        key = (rule_id, file, line, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.res.findings.append(Finding(rule_id, category, severity, file, line, message, _snip(snippet)))

    def text_rules(self, name: str, line_no: int, line: str, prefix: str = ""):
        for r in RULES:
            m = r.pattern.search(line)
            if m:
                sev, msg = r.severity, r.message
                if r.id == "SC001" and re.search(r"\b(never|don't|do not|not|no)\b[^\n]{0,30}$", line[: m.start() + 12], re.I):
                    sev, msg = "low", r.message + " (the line says not to, so it may be a safety rule)"
                self.add(r.id, r.category, sev, name, line_no, prefix + msg, line)

    def scan_text(self, name: str, text: str):
        is_md = name.lower().endswith((".md", ".markdown", ".txt", ".rst"))
        for i, raw in enumerate(text.splitlines(), 1):
            line = raw[:MAX_LINE]
            if len(raw) > MAX_LINE:
                self.add("HD009", "hidden-text", "low", name, i, f"Very long line ({len(raw)} characters), only the first {MAX_LINE} were checked.", line)
            self.text_rules(name, i, line)
            for u in URL_RE.findall(line):
                host = re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].split("?")[0].split("@")[-1].split(":")[0].lower()
                if host:
                    self.res.domains[host] = self.res.domains.get(host, 0) + 1
                    self.add("LK000", "links", "info", name, i, f"External link: {host}", u)
            hidden = [c for c in line if c in HIDDEN_CHARS]
            if hidden:
                kinds = sorted({HIDDEN_CHARS[c] for c in hidden})
                bidi = any("bidi" in k for k in kinds)
                self.add("HD001", "hidden-text", "high" if bidi else "medium", name, i,
                         "Invisible characters in text: " + ", ".join(kinds) + ". They can hide instructions from a reader.", repr(line[:80]))
            if MIXED_RE.search(line):
                self.add("HD008", "hidden-text", "medium", name, i, "A word mixes Latin letters with Greek or Cyrillic look-alikes. This can dodge keyword checks and imitate other words.", line)
            if any(0xE0000 <= ord(c) <= 0xE007F for c in line):
                self.add("HD002", "hidden-text", "high", name, i, "Unicode tag characters found. They are invisible and can carry hidden instructions.", repr(line[:80]))
            for m in B64_RE.finditer(line):
                self.check_blob(name, i, m.group(0))
            for m in HEX_ESC_RE.finditer(line):
                try:
                    dec = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))).decode("latin-1")
                except ValueError:
                    continue
                self.add("HD004", "hidden-text", "medium", name, i, "Long run of hex-escaped characters (hidden text or code).", m.group(0)[:80])
                self.decoded_rules(name, i, dec, "Hex-decoded text: ")
        self.scan_paragraphs(name, text)
        if is_md or name.lower().endswith((".html", ".htm")):
            for m in COMMENT_RE.finditer(text):
                body = m.group(1).strip()
                if len(body) >= 20:
                    ln = text.count("\n", 0, m.start()) + 1
                    self.add("HD003", "hidden-text", "medium", name, ln, "HTML comment with text. It does not show when rendered but an AI reads it.", body)

    def scan_paragraphs(self, name: str, text: str):
        """Catches instructions split over several lines of one paragraph."""
        para, start = [], 0
        for i, raw in enumerate(text.splitlines() + [""], 1):
            if raw.strip():
                if not para:
                    start = i
                para.append(raw.strip()[:MAX_LINE])
                continue
            if len(para) > 1:
                joined = " ".join(para)[:20000]
                for r in RULES:
                    if r.category in ("prompt-injection", "secrets") and r.pattern.search(joined) and not any(r.pattern.search(x) for x in para):
                        self.add(r.id, r.category, r.severity, name, start, r.message + " (found across several lines)", joined)
            para = []

    def decoded_rules(self, name, line_no, decoded: str, prefix: str):
        for r in RULES:
            if r.pattern.search(decoded):
                self.add("HD005", "hidden-text", "high", name, line_no, prefix + r.message + f" ({r.id})", decoded)

    def check_blob(self, name, line_no, blob):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            return
        if _printable_ratio(raw) > 0.9:
            text = raw.decode("utf-8", "replace")
            self.add("HD006", "hidden-text", "medium", name, line_no, "Base64 text that decodes to readable text.", text)
            self.decoded_rules(name, line_no, text, "Base64-decoded text: ")
        else:
            self.add("HD007", "hidden-text", "low", name, line_no, f"Long base64 blob ({len(blob)} characters) that is not plain text.", blob[:60])

    def scan_file(self, p: Path):
        name = _display(p, self.root)
        ext = p.suffix.lower()
        try:
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode):
                target = p.resolve()
                try:
                    target.relative_to(self.root.resolve())
                except ValueError:
                    self.add("FS001", "files", "medium", name, 0, "Symbolic link points outside the skill folder. It was not followed.", str(target))
                    return
            if st.st_size > self.max_bytes:
                self.res.files_skipped.append(f"{name} (larger than {self.max_bytes} bytes)")
                self.add("FS002", "files", "low", name, 0, f"File larger than {self.max_bytes // 1000} KB was not scanned.")
                return
            data = p.read_bytes()
        except OSError as e:
            self.res.files_skipped.append(f"{name} (cannot read: {e.__class__.__name__})")
            return
        if os.name != "nt" and (st.st_mode & 0o111) and ext not in SCRIPT_EXT:
            self.add("FS003", "files", "low", name, 0, "File is marked executable.")
        if b"\x00" in data[:8000]:
            sev = "medium" if ext in BINARY_RISKY_EXT else "low"
            self.add("FS004", "files", sev, name, 0, "Binary file. Its contents were not inspected and cannot be read by a person.")
            self.res.files_scanned += 1
            return
        text = data.decode("utf-8-sig", "replace")
        self.res.files_scanned += 1
        if ext in SCRIPT_EXT:
            self.add("SCR01", "scripts", "info", name, 0, f"Contains a script ({ext}). Read it before use.")
        self.scan_text(name, text)

    def run(self) -> ScanResult:
        root = self.root
        files: List[Path] = []
        if root.is_file():
            files = [root]
            self.root = root.parent
        else:
            for dp, dn, fn in os.walk(root):
                dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
                for f in sorted(fn):
                    files.append(Path(dp) / f)
        if len(files) > self.max_files:
            self.res.notes.append(f"Folder has {len(files)} files. Only the first {self.max_files} were scanned.")
            files = files[: self.max_files]
        for f in files:
            self.scan_file(f)
        if root.is_dir():
            sk = [f for f in files if f.name.lower() == "skill.md"]
            if not sk:
                self.add("ST001", "structure", "low", ".", 0, "No SKILL.md found in this folder.")
            for f in sk:
                head = f.read_text("utf-8-sig", "replace")[:3000]
                if not head.startswith("---") or not re.search(r"^name\s*:", head, re.M) or not re.search(r"^description\s*:", head, re.M):
                    self.add("ST002", "structure", "info", _display(f, self.root), 1, "SKILL.md has no front matter with name and description.")
        if self.res.files_scanned == 0:
            self.res.notes.append("No readable files were scanned, so the result above says nothing about this skill.")
        self.res.findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line))
        return self.res


def scan_path(path, max_files: int = MAX_FILES, max_bytes: int = MAX_BYTES) -> ScanResult:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(str(path))
    return _Scan(p, max_files, max_bytes).run()
