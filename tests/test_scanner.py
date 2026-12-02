import subprocess

import pytest

from leakguard.cli import main
from leakguard.scanner import mask, scan_git_history, scan_path, scan_text, shannon_entropy

# Fake secrets built in pieces so this test file does not trip scanners itself
AWS = "AKIA" + "Q3EGRT7XWZ4PLM2K"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"


@pytest.mark.parametrize("line,rule", [
    (f"key = '{AWS}'", "AWS access key ID"),
    (f"TOKEN={GH}", "GitHub token"),
    (f"stripe.api_key = '{STRIPE}'", "Stripe secret key"),
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "Private key block"),
    ("DB = 'postgres://admin:S3cretPass@db.internal:5432/core'", "Database URL with password"),
    ("password = 'Winter2026!Bank'", "Hard-coded password"),
])
def test_detects_known_secret_types(line, rule):
    assert rule in [f.rule for f in scan_text(line, "x.py")]


def test_ignores_placeholders():
    assert scan_text("password = 'your_password_here'", "x.py") == []


def test_allow_marker_suppresses_finding():
    assert scan_text(f"key = '{AWS}'  # leakguard:allow", "x.py") == []


def test_clean_code_has_no_findings():
    assert scan_text("def add(a, b):\n    return a + b\nname = 'Vatsal'", "x.py") == []


def test_high_entropy_string_flagged():
    found = scan_text("blob = 'q8Zr4Lw9Xv2Tn7Kp5Jm3Hb6Gc1Fd0Se'", "x.py")
    assert found and found[0].rule == "High-entropy string"


def test_entropy_low_for_repeated_text():
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy("abcdefgh") == 3


def test_secrets_are_masked_in_output():
    found = scan_text(f"key = '{AWS}'", "x.py")[0]
    assert AWS not in found.preview and found.preview == mask(AWS)


def test_line_numbers_are_correct():
    found = scan_text(f"a = 1\nb = 2\nkey = '{AWS}'", "x.py")
    assert found[0].line_no == 3


def test_scan_path_skips_binary_and_vendor_dirs(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text(f"k='{AWS}'")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG" + AWS.encode())
    (tmp_path / "app.py").write_text(f"k='{AWS}'")
    found = scan_path(tmp_path)
    assert len(found) == 1 and found[0].source.endswith("app.py")


def test_cli_exit_codes(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1")
    assert main([str(tmp_path)]) == 0
    (tmp_path / "bad.py").write_text(f"k='{AWS}'")
    assert main([str(tmp_path)]) == 1


def test_cli_fail_on_threshold(tmp_path):
    (tmp_path / "a.py").write_text("blob = 'q8Zr4Lw9Xv2Tn7Kp5Jm3Hb6Gc1Fd0Se'")  # LOW only
    assert main([str(tmp_path)]) == 0
    assert main([str(tmp_path), "--fail-on", "LOW"]) == 1


def test_git_history_finds_deleted_secret(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)
    git("init")
    git("config", "user.email", "t@t.com"); git("config", "user.name", "t")
    f = tmp_path / "config.py"
    f.write_text(f"KEY = '{STRIPE}'\n"); git("add", "."); git("commit", "-m", "add key")
    f.write_text("KEY = os.environ['KEY']\n"); git("commit", "-am", "remove key")
    assert scan_path(tmp_path) == []                       # gone from current code...
    history = scan_git_history(tmp_path)
    assert any(h.rule == "Stripe secret key" for h in history)  # ...but still in history
