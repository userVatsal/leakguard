"""LeakGuard: finds leaked secrets (API keys, passwords, private keys) in code and git history."""
from __future__ import annotations

import math
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

# Each rule: name, severity, compiled pattern
RULES = [
    ("AWS access key ID", "HIGH", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", "HIGH", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Stripe secret key", "HIGH", re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{20,}\b")),
    ("Slack token", "HIGH", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Private key block", "CRITICAL", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("JWT", "MEDIUM", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Database URL with password", "HIGH", re.compile(r"\b(postgres|postgresql|mysql|mongodb(\+srv)?|redis)://[^:\s/]+:[^@\s]+@")),
    ("Hard-coded password", "MEDIUM", re.compile(r"(?i)(?<![a-z])(password|passwd|pwd|secret|api_?key|token)['\"]?\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
]

# Long random-looking strings assigned to variables
CANDIDATE = re.compile(r"['\"]([A-Za-z0-9+/=_\-]{24,})['\"]")
ENTROPY_THRESHOLD = 4.5

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".pytest_cache", ".next"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".ico", ".woff", ".woff2", ".lock"}
ALLOW_MARKER = "leakguard:allow"
PLACEHOLDERS = ("example", "placeholder", "changeme", "your_", "xxxx", "dummy")


@dataclass(frozen=True)
class Finding:
    source: str
    line_no: int
    rule: str
    severity: str
    preview: str

    def as_text(self) -> str:
        return f"[{self.severity}] {self.rule} in {self.source}:{self.line_no}  {self.preview}"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def mask(secret: str) -> str:
    """Never print a full secret: keep 4 characters at each end."""
    return secret if len(secret) <= 8 else f"{secret[:4]}...{secret[-4:]}"


def scan_line(line: str, source: str, line_no: int) -> list[Finding]:
    if ALLOW_MARKER in line:
        return []
    found: list[Finding] = []
    for name, severity, pattern in RULES:
        m = pattern.search(line)
        if not m:
            continue
        value = m.group(2) if name == "Hard-coded password" else m.group(0)
        if any(p in value.lower() for p in PLACEHOLDERS):
            continue
        found.append(Finding(source, line_no, name, severity, mask(value)))
    if not found:
        for m in CANDIDATE.finditer(line):
            value = m.group(1)
            if shannon_entropy(value) >= ENTROPY_THRESHOLD and not any(p in value.lower() for p in PLACEHOLDERS):
                found.append(Finding(source, line_no, "High-entropy string", "LOW", mask(value)))
                break
    return found


def scan_text(text: str, source: str) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), start=1):
        out.extend(scan_line(line, source, i))
    return out


def scan_path(root: str | Path) -> list[Finding]:
    root = Path(root)
    files = [root] if root.is_file() else []
    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            files += [Path(dirpath) / f for f in filenames]
    out: list[Finding] = []
    for f in files:
        if f.suffix.lower() in SKIP_EXT:
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        out.extend(scan_text(text, str(f)))
    return out


def scan_git_history(repo: str | Path) -> list[Finding]:
    """Scan every line ever added in the repo's history, so deleted secrets are still caught."""
    log = subprocess.run(["git", "-C", str(repo), "log", "-p", "--all", "--no-color", "--format=commit %H"],
                         capture_output=True, text=True, check=True).stdout
    out: list[Finding] = []
    commit, path, new_line = "", "", 0
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:8]
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            new_line = int(m.group(1)) if m else 0
        elif line.startswith("+") and not line.startswith("+++"):
            out.extend(scan_line(line[1:], f"{commit}:{path}", new_line))
            new_line += 1
        elif not line.startswith("-"):
            new_line += 1
    return out
