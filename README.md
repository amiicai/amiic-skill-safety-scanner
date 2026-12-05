# Skill Safety Scanner

![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![Python](https://img.shields.io/badge/python-3.8%2B-3776ab) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

A command-line tool that reads an AI skill (a folder with a `SKILL.md` and maybe scripts) and flags patterns that deserve a human look: external links, download-and-run commands, hidden or encoded text, requests for secrets, prompt-injection style instructions and suspicious scripts.

**It cannot tell you a skill is safe.** It matches known risky patterns. A clean result means "nothing known was found", not "trust this".

![Screenshot](screenshot.png)

## Use

```
python -m skill_safety_scanner path/to/skill-folder
python -m skill_safety_scanner path/to/SKILL.md --json
python -m skill_safety_scanner skills/ --fail-on high      # exit code 1 for CI
```

Or install it: `pip install .` then `skill-safety-scan path/to/skill`.

Options: `--json`, `--min-severity {info,low,medium,high,critical}`, `--verbose` (list every link), `--fail-on {low,medium,high,critical}`, `--no-color`, `--color`, `--max-files`, `--max-bytes`.
Exit codes: 0 done, 1 a finding at the `--fail-on` level or above, 2 path not found.

Standard library only. Works on Windows, macOS and Linux (paths are shown with forward slashes, CRLF and BOM files are handled).

## Browser version

Live preview: https://amiic-skill-safety-scanner.pages.dev

![Browser version](screenshot-web.png)

The page runs this same Python package in the browser with Pyodide (one engine, no port). Paste a SKILL.md or add files or a folder. Files are written to Pyodide's in-memory file system and never leave the browser. `sh build.sh` builds `dist/` (page, the package files and sample skills). Limits in the browser: 300 files, 5 MB in total.

## What it flags

| Category | Examples |
| --- | --- |
| download-and-run | `curl ... \| sh`, PowerShell `iwr ... \| iex`, encoded PowerShell, base64 piped to a shell, packages installed from URLs |
| code-execution | `eval`, `exec`, `os.system`, `shell=True`, dynamic imports, `sudo` |
| destructive / persistence | `rm -rf /`, `del /f`, cron, `schtasks`, editing `.bashrc` or the Windows Run key |
| secrets | asking for passwords or API keys, reading `~/.ssh`, `.env`, keychains, browser data |
| exfiltration | webhook and paste sites, `curl -d` with local data, raw sockets |
| prompt-injection | "ignore previous instructions", "do not tell the user", role resets, "run without asking" |
| hidden-text | zero-width and bidi characters, Unicode tag characters, HTML comments, base64 and hex text (decoded and re-scanned), Latin/Cyrillic look-alikes |
| links | every external domain, link shorteners, raw IPs, `http://`, punycode |
| files | binaries (not inspected), symlinks leaving the folder, oversize files, scripts present |

Risk levels: NOTHING FLAGGED, LOW, MEDIUM, HIGH, CRITICAL (the highest finding decides; five or more LOW findings count as MEDIUM).

## Limits

- Pattern matching only. It does not understand meaning.
- Not detected (tested, see `tests/`): other languages, ROT13 and similar ciphers, obfuscated commands such as `c''url`, instructions that depend on later web content.
- A link is listed, not judged. The tool never opens links, so it cannot know what they serve now or later.
- Binary files are flagged, not read.
- False alarms happen. Documents that explain rules ("never ask for a password") can match; lines that clearly say "not" are lowered to LOW, but others will still show up.
- It reads files only. It never runs, imports or installs anything from the skill.
- Tested with Python 3.10 on Linux. Windows behavior is covered by tests with CRLF files, BOMs and Windows-style paths, not by a run on Windows.

## Samples and tests

`samples/safe-skill` is a harmless skill. `samples/malicious-skill` is a deliberately bad skill built from fake domains and inert text, so it never contacts anything. Do not run its scripts.

```
python -m unittest discover -s tests
```

MIT License. Free tool by AMIIC AI.
