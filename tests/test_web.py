"""The web page must run the same code as the package, and must never contain a whole secret."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "web"))

import web_api  # noqa: E402

from leakguard.scanner import scan_path  # noqa: E402


def test_build_script_output_is_up_to_date():
    r = subprocess.run([sys.executable, str(ROOT / "web/build.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_sample_finds_four_secrets_and_skips_the_safe_lines():
    found = web_api.scan(web_api.SAMPLE, "MEDIUM")["findings"]
    assert [f["line_no"] for f in found] == [5, 6, 9, 10]


def test_raising_the_limit_lets_medium_findings_through():
    text = 'password = "' + "Winter" + '2026Lion"'
    assert web_api.scan(text, "MEDIUM")["blocking"] == 1
    assert web_api.scan(text, "HIGH")["blocking"] == 0


def test_own_source_is_clean():
    for name in ("web_api.py", "bundle.json"):
        assert [f for f in scan_path(ROOT / "web" / name) if f.severity in ("HIGH", "CRITICAL")] == [], name


def test_passwords_with_a_prefix_or_quoted_key_are_found():
    value = "Winter" + "2026Lion"
    for line in (f'DB_PASSWORD = "{value}"', f'"password": "{value}"', f"client_secret: '{value}'"):
        assert web_api.scan(line, "MEDIUM")["blocking"] == 1, line
