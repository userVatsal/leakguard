# LeakGuard

Finds leaked secrets (API keys, passwords, private keys, database URLs) in code **and in git history**, before they reach production.

A secret deleted from the code is still in the git history, and anyone who clones the repository can read it. LeakGuard scans both.

![LeakGuard blocking a merge](docs/screenshot.png)

## Try it in the browser

The page in `web/` runs this project's own Python in the browser, so it can't drift from the code. Nothing typed into it is sent anywhere.

```bash
python3 -m http.server -d web 8000    # then open http://localhost:8000
python3 web/build.py                  # rebuild after changing the code (a test checks this)
```

To put it online, import the repo at [vercel.com/new](https://vercel.com/new) and set the root directory to `web`.

## What it does
- 9 detection rules: AWS, GitHub, Stripe, Slack and Google keys, private key blocks, JWTs, database URLs with passwords, and hard-coded passwords.
- Entropy check for random-looking strings that match no rule.
- Masks every secret in its output, so the report never leaks the secret again.
- Skips placeholders such as `your_password_here`; add `# leakguard:allow` to a line to accept it.
- Exits with code 1 at a severity you choose, so a GitHub Actions check or pre-commit hook blocks the merge.

## Use it
```bash
pip install git+https://github.com/userVatsal/leakguard

leakguard .                      # scan the current folder
leakguard . --history            # also scan every commit
leakguard . --fail-on HIGH --json
leakguard . --exclude 'tests/*'               # skip fake keys in your tests
python -m pytest -q                            # 24 tests
```

## Limits
- The rules catch common formats. A password split across lines, or stored under an unusual name, can slip through.
- False alarms have not been measured on a wide set of public projects yet.

Built by Vatsal Pareshkumar.
