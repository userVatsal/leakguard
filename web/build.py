"""Packs this project's Python into bundle.json for the web page. Run after changing the code:

    python web/build.py            # rebuild
    python web/build.py --check    # fail if bundle.json is out of date (used by the tests)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATHS = ["", "web"]
FILES = {"leakguard/__init__.py": "leakguard/__init__.py", "leakguard/scanner.py": "leakguard/scanner.py",
         "web/web_api.py": "web_api.py"}


def build() -> str:
    for p in PATHS:
        sys.path.insert(0, str(ROOT / p))
    import web_api

    files = {dest: (ROOT / src).read_text(encoding="utf-8") for src, dest in FILES.items()}
    return json.dumps({"files": files, "initial": web_api.initial()}, ensure_ascii=False, indent=1) + "\n"


if __name__ == "__main__":
    out, text = ROOT / "web" / "bundle.json", build()
    if "--check" in sys.argv:
        if not out.exists() or out.read_text(encoding="utf-8") != text:
            sys.exit("web/bundle.json is out of date. Run: python web/build.py")
        print("web/bundle.json is up to date")
    else:
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out.relative_to(ROOT)}")
