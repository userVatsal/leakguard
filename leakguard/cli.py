"""Command line: leakguard [path] [--history] [--fail-on LEVEL]. Exits 1 when it finds secrets, so CI blocks the merge."""
import argparse
import json
import sys

from .scanner import scan_git_history, scan_path

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="leakguard", description="Find leaked secrets in code and git history.")
    p.add_argument("path", nargs="?", default=".", help="file or folder to scan (default: current folder)")
    p.add_argument("--history", action="store_true", help="also scan every commit in the git history")
    p.add_argument("--fail-on", choices=LEVELS, default="MEDIUM", help="lowest severity that fails the run")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    a = p.parse_args(argv)

    findings = scan_path(a.path)
    if a.history:
        findings += scan_git_history(a.path)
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
