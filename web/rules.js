// Made by web/build.py from leakguard/scanner.py. Don't edit by hand.
export default {
 "rules": [
  [
   "AWS access key ID",
   "HIGH",
   "\\b(AKIA|ASIA)[0-9A-Z]{16}\\b",
   ""
  ],
  [
   "GitHub token",
   "HIGH",
   "\\bgh[pousr]_[A-Za-z0-9]{36,}\\b",
   ""
  ],
  [
   "Stripe secret key",
   "HIGH",
   "\\bsk_(live|test)_[A-Za-z0-9]{20,}\\b",
   ""
  ],
  [
   "Slack token",
   "HIGH",
   "\\bxox[abprs]-[A-Za-z0-9-]{10,}\\b",
   ""
  ],
  [
   "Google API key",
   "HIGH",
   "\\bAIza[0-9A-Za-z_\\-]{35}\\b",
   ""
  ],
  [
   "Private key block",
   "CRITICAL",
   "-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
   ""
  ],
  [
   "JWT",
   "MEDIUM",
   "\\beyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\b",
   ""
  ],
  [
   "Database URL with password",
   "HIGH",
   "\\b(postgres|postgresql|mysql|mongodb(\\+srv)?|redis)://[^:\\s/]+:[^@\\s]+@",
   ""
  ],
  [
   "Hard-coded password",
   "MEDIUM",
   "(?<![a-z])(password|passwd|pwd|secret|api_?key|token)['\\\"]?\\s*[:=]\\s*['\\\"]([^'\\\"]{8,})['\\\"]",
   "i"
  ]
 ],
 "candidate": "['\\\"]([A-Za-z0-9+/=_\\-]{24,})['\\\"]",
 "entropy": 4.5,
 "allow": "leakguard:allow",
 "placeholders": [
  "example",
  "placeholder",
  "changeme",
  "your_",
  "xxxx",
  "dummy"
 ]
};
