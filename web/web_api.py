"""The functions the web page calls. All the detection happens in leakguard.scanner."""
import json
import re

from leakguard.scanner import RULES, scan_text

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Made-up keys, joined at run time so no scanner (ours or GitHub's) ever sees a key in this file.
SAMPLE = "\n".join([
    "import os",
    "",
    "# settings.py",
    'DEBUG = True',
    f'AWS_KEY = "{"AKIA" + "Q3EGR7T2WMX9KD5P"}"',
    'DATABASE_URL = "' + "postgres" + "://admin:" + "Tr0ub4dor" + '@db.internal/shop"',
    'API_KEY = os.environ["API_KEY"]          # fine: read from the environment',
    'password = "your_password_here"          # fine: a placeholder',
    f'admin_password = "{"Winter" + "2026" + "!Lion"}"',
    f'GITHUB = "{"ghp" + "_" + "k2Jf9Qm4Xv7Lw1Rb8Nc3Td6Hy5Gs0Pz2Ua4E"}"',
])


def scan(text: str, fail_on: str) -> dict:
    found = [f.__dict__ for f in scan_text(text, "pasted code")]
    blocking = sum(LEVELS.index(f["severity"]) >= LEVELS.index(fail_on) for f in found)
    return {"text": text, "findings": found, "blocking": blocking, "lines": len(text.splitlines())}


def initial() -> dict:
    """Saved example shown while Python loads. Secrets are blanked so bundle.json never holds a whole one."""
    first = scan(SAMPLE, "MEDIUM")
    lines = first["text"].split("\n")
    for f in first["findings"]:
        i = f["line_no"] - 1
        lines[i] = re.sub(r'"([^"]{9,})"', lambda m: f'"{m[1][:4]}{"\u2022" * 8}"', lines[i])
    first["text"] = "\n".join(lines)
    return {"scan": first, "rules": [{"name": n, "severity": s} for n, s, _ in RULES]}


def handle(action: str, payload: str) -> str:
    data = json.loads(payload)
    if action == "sample":
        return json.dumps(SAMPLE)
    return json.dumps(scan(data["text"], data["fail_on"]))
