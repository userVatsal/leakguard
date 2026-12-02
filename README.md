# LeakGuard

Finds leaked secrets (API keys, passwords, private keys, database URLs) in code **and in git history**, before they reach production.

A secret deleted from the code is still in the git history, and anyone who clones the repository can read it. LeakGuard scans both.

## What it does
- 9 detection rules: AWS, GitHub, Stripe, Slack and Google keys, private key blocks, JWTs, database URLs with passwords, and hard-coded passwords.
- Entropy check for random-looking strings that match no rule.
- Masks every secret in its output, so the report never leaks the secret again.
- Skips placeholders such as `your_password_here`; add `# leakguard:allow` to a line to accept it.
- Exits with code 1 at a severity you choose, so a GitHub Actions check or pre-commit hook blocks the merge.

## Use it
```bash
python -m leakguard.cli .                      # scan the current folder
python -m leakguard.cli . --history            # also scan every commit
python -m leakguard.cli . --fail-on HIGH --json
python -m pytest -q                            # 17 tests
```

Built by Vatsal Pareshkumar.
