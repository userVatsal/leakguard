"""Writes the scanner's rules into rules.js for the web page. Run after changing the rules:

    python web/build.py            # rebuild
    python web/build.py --check    # fail if rules.js is out of date (used by the tests)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from leakguard import scanner  # noqa: E402


def js_regex(pattern) -> list[str]:
    """Python writes "ignore case" inside the pattern; JavaScript takes it as a separate flag."""
    src = pattern.pattern
    return [src[4:], "i"] if src.startswith("(?i)") else [src, ""]


def build() -> str:
    data = {"rules": [[name, severity, *js_regex(p)] for name, severity, p in scanner.RULES],
            "candidate": scanner.CANDIDATE.pattern, "entropy": scanner.ENTROPY_THRESHOLD,
            "allow": scanner.ALLOW_MARKER, "placeholders": scanner.PLACEHOLDERS}
    return ("// Made by web/build.py from leakguard/scanner.py. Don't edit by hand.\n"
            f"export default {json.dumps(data, indent=1)};\n")


if __name__ == "__main__":
    out, text = ROOT / "web" / "rules.js", build()
    if "--check" in sys.argv:
        if not out.exists() or out.read_text(encoding="utf-8") != text:
            sys.exit("web/rules.js is out of date. Run: python web/build.py")
        print("web/rules.js is up to date")
    else:
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out.relative_to(ROOT)}")
