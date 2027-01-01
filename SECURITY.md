# Security

## Reporting a problem

Please don't open a public issue. Email [userVatsal@outlook.com](mailto:userVatsal@outlook.com) with what you found and how to repeat it.

## Guardrails in this repo

- Every secret in the output is masked. A test checks that the web demo never ships a whole one.
- The web page does all its work in the browser and sends nothing anywhere.
- If a real key leaks, replace it first. Removing it from the code is not enough, because it stays in the history.
