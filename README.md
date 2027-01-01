# LeakGuard

**Finds passwords and keys in your code and in its history, then stops the merge.**

[![LeakGuard on a computer and a phone, showing a case file with a password blacked out](docs/images/showcase.png)](https://leakguard-gilt.vercel.app)

**[Try LeakGuard live](https://leakguard-gilt.vercel.app)**

Deleting a password from your code doesn't remove it from git. Anyone who copies the repo can still read it in an old commit. LeakGuard checks both places.

## Try it in ten seconds

Open the [live page](https://leakguard-gilt.vercel.app) on your phone. It shows a made-up file with four secrets blacked out. Tap each one to fix it, and the stamp changes from **Blocked** to **Cleared**. You can also paste your own code. Nothing you paste leaves your device.

![Before and after: Blocked with four secrets, then Cleared](docs/images/verdict.png)

## What it does

- **Nine rules:** AWS, GitHub, Stripe, Slack and Google keys, private keys, login tokens, database addresses with passwords, and passwords typed into code.
- **A randomness check** for long, random-looking text that no rule recognises.
- **Hides what it finds.** The report never shows a whole secret.
- **Ignores placeholders** such as `your_password_here`. Add `# leakguard:allow` to accept a line.

## Use it on your project

```bash
pip install git+https://github.com/userVatsal/leakguard

leakguard .                                   # scan this folder
leakguard . --history                         # also scan every past commit
leakguard . --fail-on HIGH --json             # only fail on serious finds
leakguard . --exclude 'tests/*'               # skip fake keys in your tests
```

It exits with an error when it finds something, so it can block a merge in GitHub Actions or a pre-commit hook. My own repos use it on every push: see [the workflow](.github/workflows/leakguard.yml).

## Run the web page

```bash
git clone https://github.com/userVatsal/leakguard && cd leakguard
python3 -m http.server -d web 8000
```

Then open <http://localhost:8000>. The page checks text in your browser, using rules exported from `scanner.py`. A test runs 600 random snippets through both and fails if they ever disagree. After changing a rule, run `python3 web/build.py`.

## Where things are

| Path | What's there |
| --- | --- |
| `leakguard/scanner.py` | The rules and the scanner |
| `leakguard/cli.py` | The command line |
| `web/` | The web page |
| `tests/` | 24 tests (`python -m pytest -q`) |

## Limits and next steps

- A password split across lines, or stored under an unusual name, can slip through.
- **Next:** measure false alarms on 20 public projects, then tune the rules.

---

Built by **Vatsal Pareshkumar**, BSc Artificial Intelligence, De Montfort University · [GitHub](https://github.com/userVatsal) · [LinkedIn](https://linkedin.com/in/uservatsal)
