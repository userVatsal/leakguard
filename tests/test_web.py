"""The web page must find exactly what the package finds, and its files must never contain a whole secret."""
import json
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from leakguard.scanner import scan_path, scan_text

ROOT = Path(__file__).resolve().parent.parent
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")


def page(expression: str, data=None):
    """Runs an expression against the page's own scanner."""
    code = ("import {readFileSync} from 'node:fs';import * as s from './scan.js';import * as samples from './samples.js';"
            "const data = JSON.parse(readFileSync(0, 'utf8'));"
            f"process.stdout.write(JSON.stringify({expression}))")
    r = subprocess.run(["node", "--input-type=module", "-e", code], cwd=ROOT / "web",
                       input=json.dumps(data), capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def package(text: str) -> list:
    return [[f.line_no, f.rule, f.severity] for f in scan_text(text, "x")]


def test_rules_file_is_up_to_date():
    r = subprocess.run([sys.executable, str(ROOT / "web/build.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@needs_node
def test_leaky_sample_has_four_secrets_and_safe_sample_has_none():
    samples = page("samples")
    assert [f[0] for f in package(samples["leaky"])] == [2, 3, 5, 6]
    assert package(samples["safe"]) == []


@needs_node
def test_page_and_package_agree_on_random_code():
    rng = random.Random(7)
    alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    upper = alnum[:26] + alnum[52:]

    def chars(pool, low, high):
        return "".join(rng.choices(pool, k=rng.randint(low, high)))

    makers = [
        lambda: rng.choice(["AKIA", "ASIA", "AKIB"]) + chars(upper, 15, 17),
        lambda: "gh" + rng.choice("posrx") + "_" + chars(alnum, 34, 38),
        lambda: "sk" + "_" + rng.choice(["live", "test", "demo"]) + "_" + chars(alnum, 18, 24),
        lambda: "xox" + rng.choice("abz") + "-" + chars(alnum + "-", 8, 14),
        lambda: "AI" + "za" + chars(alnum + "_-", 34, 36),
        lambda: "-----BEGIN " + rng.choice(["", "RSA ", "EC ", "FOO "]) + "PRIVATE" + " KEY-----",
        lambda: "ey" + "J" + ".".join(chars(alnum, 8, 14) for _ in range(3)),
        lambda: rng.choice(["postgres", "mongodb+srv", "redis", "http"]) + "://bob:" + chars(alnum, 0, 9) + "@host/db",
        lambda: chars(alnum + "+/=", 20, 48),
        lambda: rng.choice(["your_password_here", "changeme1234", "short", "pässwörd-ünïcode", "a\u2028b"]),
    ]
    shapes = ['{k} = "{v}"', "{k}: '{v}'", '"{k}": "{v}"', "{k}={v}", '{k} = "{v}"  # leakguard:allow', 'x("{v}", "{v}")']
    names = ["password", "DB_PASSWORD", "apikey", "API_KEY", "mytoken", "client_secret", "x", "Pwd"]
    texts = ["\n".join(rng.choice(shapes).format(k=rng.choice(names), v=rng.choice(makers)()) for _ in range(5))
             + rng.choice(["", "\n", "\r\n"]) for _ in range(600)]
    got = page("data.map((t) => s.scan(t).map((f) => [f.line, f.rule, f.severity]))", texts)
    assert sum(map(len, got)) > 500
    for text, found in zip(texts, got):
        assert found == package(text), text


def test_own_source_is_clean():
    for path in (ROOT / "web").glob("*.*"):
        if path.suffix in (".js", ".html", ".py"):
            assert [f for f in scan_path(path) if f.severity in ("HIGH", "CRITICAL")] == [], path.name


def test_passwords_with_a_prefix_or_quoted_key_are_found():
    value = "Winter" + "2026Lion"
    for line in (f'DB_PASSWORD = "{value}"', f'"password": "{value}"', f"client_secret: '{value}'"):
        assert len(package(line)) == 1, line
