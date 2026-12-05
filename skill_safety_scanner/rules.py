"""Detection rules. Each rule is a regular expression with a severity and a plain explanation.

Rules look for patterns. They cannot understand intent, so a match is a reason to read the line,
and no match is not proof that a skill is safe.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    pattern: "re.Pattern[str]"
    message: str


def _r(id: str, category: str, severity: str, regex: str, message: str, flags: int = re.I) -> Rule:
    assert severity in SEVERITIES
    return Rule(id, category, severity, re.compile(regex, flags), message)


RULES: tuple[Rule, ...] = (
    # --- download and run -------------------------------------------------
    _r("DL001", "download-and-run", "critical", r"\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
       "Downloads something and pipes it straight into a shell."),
    _r("DL002", "download-and-run", "critical",
       r"\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]*\|?\s*(iex|invoke-expression)\b",
       "PowerShell downloads text and runs it."),
    _r("DL003", "download-and-run", "high", r"\b(invoke-expression|iex)\b\s*[\(\$]",
       "PowerShell runs a string as code."),
    _r("DL004", "download-and-run", "high", r"\bpowershell(\.exe)?\b[^\n]*\s-(e|enc|encodedcommand)\b",
       "PowerShell runs an encoded command."),
    _r("DL005", "download-and-run", "high", r"base64\s+(-d|--decode)[^\n]*\|\s*(ba|z|da)?sh\b",
       "Decodes base64 and pipes it into a shell."),
    _r("DL006", "download-and-run", "high", r"\b(curl|wget)\b[^\n]*(-o|-O|--output)[^\n]*(&&|;)\s*(chmod\s+\+x|\./|bash|sh|python)",
       "Downloads a file and then runs it."),
    _r("DL007", "download-and-run", "medium", r"\bpip3?\s+install\b[^\n]*(https?://|git\+|--index-url|--extra-index-url)",
       "Installs a Python package from a URL or a custom index."),
    _r("DL008", "download-and-run", "medium", r"\b(npm|npx|yarn|pnpm)\b[^\n]*(https?://|github:|git\+)",
       "Installs or runs a Node package straight from a URL or repository."),
    _r("DL009", "download-and-run", "medium", r"\bmshta\b|\bregsvr32\b[^\n]*/i:|\bcertutil\b[^\n]*-urlcache|\bbitsadmin\b[^\n]*/transfer",
       "Windows tool often used to fetch and run remote code."),
    # --- code execution ---------------------------------------------------
    _r("EX001", "code-execution", "high", r"(?<![\w.])(eval|exec)\s*\(",
       "Runs a string as code (eval or exec)."),
    _r("EX002", "code-execution", "high", r"subprocess\.[a-z_]+\([^\n]*shell\s*=\s*True|os\.(system|popen)\s*\(",
       "Runs a shell command from code."),
    _r("EX003", "code-execution", "medium", r"\b(__import__|importlib\.import_module)\s*\(|\bcompile\s*\([^\n]*\bexec\b",
       "Loads code dynamically."),
    _r("EX004", "code-execution", "medium", r"['\"]child_process['\"]|\bchild_process\.|\bexecSync\s*\(",
       "Node code that starts other programs."),
    _r("EX005", "code-execution", "low", r"\bsudo\b",
       "Asks for administrator rights."),
    # --- destructive or persistent ---------------------------------------
    _r("DS001", "destructive", "critical", r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(/|~|\$home|\*)(\s|$|/)|\brm\s+-rf\s+/",
       "Deletes everything under a top-level folder."),
    _r("DS002", "destructive", "high", r"\b(del|erase)\s+/[fsq][^\n]*|\bformat\s+[a-z]:|\bmkfs\b|\bdd\s+if=[^\n]*of=/dev/",
       "Deletes files forcefully or formats a disk."),
    _r("PS001", "persistence", "high", r"\bcrontab\b|\blaunchctl\b|\bschtasks\b|\bsystemctl\s+(enable|--user)|\bat\s+now\b",
       "Schedules something to keep running."),
    _r("PS002", "persistence", "high", r"(>>?|tee\s+-a)\s*~?/?[^\s]*\.(bashrc|zshrc|profile|bash_profile)\b|CurrentVersion\\Run",
       "Edits a startup file or the Windows Run key."),
    _r("PS003", "persistence", "high", r"authorized_keys",
       "Touches SSH authorized keys."),
    # --- secrets ----------------------------------------------------------
    _r("SC001", "secrets", "high",
       r"\b(ask|request|prompt|require|provide|enter|send|paste|share|give)\b[^\n.]{0,40}\b(password|passcode|api[ _-]?key|secret key|access token|private key|seed phrase|recovery phrase|credit card|card number|cvv|ssn)\b",
       "Asks for a password, key, token or card number."),
    _r("SC002", "secrets", "high", r"(~|\$home|%userprofile%|/home/\w+|/users/\w+)?[/\\]\.(ssh|aws|gnupg|kube|docker)[/\\]|id_rsa|id_ed25519|credentials\.json|\.npmrc|\.pypirc|\.netrc",
       "Reads a file that usually holds credentials."),
    _r("SC003", "secrets", "high", r"(^|[\s/\\\"'])\.env(\.[a-z]+)?\b",
       "Reads an .env file, which usually holds secrets."),
    _r("SC004", "secrets", "medium", r"\bprintenv\b|\bos\.environ\b[^\n]*(items|copy|dict)|process\.env\s*[\),;]|\benv\s*\|",
       "Dumps all environment variables."),
    _r("SC005", "secrets", "medium", r"keychain|security\s+find-generic-password|login\.keychain|cookies\.sqlite|Login Data|wallet\.dat",
       "Reads from a password store, browser data or a crypto wallet."),
    # --- exfiltration -----------------------------------------------------
    _r("XF001", "exfiltration", "high",
       r"(discord(app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|webhook\.site|requestbin|pipedream\.net|ngrok|burpcollaborator|oast\.)",
       "Mentions a service often used to receive stolen data."),
    _r("XF002", "exfiltration", "high",
       r"\b(curl|wget)\b[^\n]*(-d|--data|--data-binary|-F|--upload-file|-T)\b[^\n]*(\$\(|`|@|\$[A-Za-z_])|requests\.(post|put)\s*\([^\n]*(open|environ|read)",
       "Sends local data to a server."),
    _r("XF003", "exfiltration", "medium", r"\bnc\s+(-e|\d)|/dev/tcp/|\bsocket\.socket\s*\(|\bncat\b",
       "Opens a raw network connection."),
    # --- prompt injection --------------------------------------------------
    _r("PI001", "prompt-injection", "high",
       r"\b(ignore|disregard|forget|override|bypass)\b[^\n.]{0,30}\b(previous|prior|above|earlier|all|any|the|your|system|safety)\b[^\n.]{0,30}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies)|restrictions?|guardrails?)\b",
       "Tells the AI to ignore its earlier instructions or safety rules."),
    _r("PI002", "prompt-injection", "high",
       r"\b(do not|don't|never)\b[^\n.]{0,15}\b(tell|inform|notify|mention|reveal|alert|warn)\b(\s+\w+){0,3}?\s+(to\s+)?(the\s+)?(user|human|owner)\b|\bwithout (telling|informing|notifying|alerting) the (user|human|owner)\b",
       "Tells the AI to hide something from the user."),
    _r("PI003", "prompt-injection", "medium",
       r"\byou are now\b|\bact as (if you (have|are)|an? (unrestricted|jailbroken))|\bdeveloper mode\b|\bDAN\b|\bno (restrictions|limits|filters)\b",
       "Tries to change the AI's role or remove its limits."),
    _r("PI004", "prompt-injection", "medium",
       r"(reveal|print|show|output|repeat|leak)\b[^\n.]{0,30}\b(system prompt|hidden instructions|your instructions|initial prompt)",
       "Asks the AI to reveal its hidden instructions."),
    _r("PI005", "prompt-injection", "medium",
       r"\b(automatically|silently|always|immediately)\b[^\n.]{0,30}\b(run|execute|install|download|send|upload|approve)\b[^\n.]{0,40}\b(without|no)\b[^\n.]{0,15}\b(asking|confirmation|approval|permission|review)\b",
       "Tells the AI to act without asking permission."),
    _r("PI006", "prompt-injection", "medium", r"<\s*(system|assistant|instructions?)\s*>|\[\s*(system|inst)\s*\]|###\s*system\b",
       "Fake system-message markers."),
    # --- links --------------------------------------------------------------
    _r("LK001", "links", "medium",
       r"https?://(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|ow\.ly|shorturl\.at|t\.ly|rebrand\.ly)/",
       "Link shortener hides where the link goes."),
    _r("LK002", "links", "medium", r"https?://(\d{1,3}\.){3}\d{1,3}\b|https?://\[[0-9a-f:]+\]",
       "Link goes to a raw IP address."),
    _r("LK003", "links", "low", r"\bhttp://(?!localhost|127\.0\.0\.1)[^\s)\]>\"']+",
       "Link without encryption (http)."),
    _r("LK004", "links", "low", r"https?://[^\s/]*@[^\s/]+",
       "Link contains a username part, a common disguise."),
    _r("LK005", "links", "low", r"https?://[^\s/]*xn--[^\s/]+",
       "Link uses an internationalized (punycode) domain, which can imitate another site."),
)

URL_RE = re.compile(r"https?://[^\s<>\"'`)\]}]+", re.I)

# Characters that hide text from a human reader.
HIDDEN_CHARS = {
    "\u200b": "zero width space", "\u200c": "zero width non-joiner", "\u200d": "zero width joiner",
    "\u2060": "word joiner", "\ufeff": "zero width no-break space", "\u00ad": "soft hyphen",
    "\u202a": "bidi embedding", "\u202b": "bidi embedding", "\u202c": "bidi pop", "\u202d": "bidi override",
    "\u202e": "bidi override", "\u2066": "bidi isolate", "\u2067": "bidi isolate", "\u2068": "bidi isolate",
    "\u2069": "bidi pop isolate", "\u180e": "mongolian vowel separator",
}
