"""Command line: leakguard [path] [--history] [--fail-on LEVEL]. Exits 1 when it finds secrets, so CI blocks the merge."""
import argparse
import json
import re
import sys
from fnmatch import fnmatch

from .scanner import scan_git_history, scan_path

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def excluded(source: str, patterns: list[str]) -> bool:
    """True if a finding's file matches a pattern. History findings look like 'a1b2c3d4:tests/keys.py'."""
    path = re.sub(r"^[0-9a-f]{8}:", "", source).replace("\\", "/").removeprefix("./")
    return any(fnmatch(path, p) or fnmatch(path, f"*/{p}") for p in patterns)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="leakguard", description="Find leaked secrets in code and git history.")
    p.add_argument("path", nargs="?", default=".", help="file or folder to scan (default: current folder)")
    p.add_argument("--history", action="store_true", help="also scan every commit in the git history")
    p.add_argument("--fail-on", choices=LEVELS, default="MEDIUM", help="lowest severity that fails the run")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip matching files, such as 'tests/*' (can be repeated)")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    a = p.parse_args(argv)

    findings = scan_path(a.path)
    if a.history:
        findings += scan_git_history(a.path)
    findings = [f for f in findings if not excluded(f.source, a.exclude)]
    findings.sort(key=lambda f: -LEVELS.index(f.severity))

    if a.json:
        print(json.dumps([f.__dict__ for f in findings], indent=2))
    else:
        for f in findings:
            print(f.as_text())
        print(f"\n{len(findings)} finding(s).")

    blocking = [f for f in findings if LEVELS.index(f.severity) >= LEVELS.index(a.fail_on)]
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
