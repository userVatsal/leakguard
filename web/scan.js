// The same checks as leakguard/scanner.py, using the same rules (rules.js is made from it).
// tests/test_web.py runs both on the same text and fails if they ever disagree.
// It all runs in the browser: nothing typed on the page is sent anywhere.
import data from './rules.js';

const rules = data.rules.map(([name, severity, src, flags]) => ({ name, severity, re: new RegExp(src, flags) }));
export const ruleList = rules.map(({ name, severity }) => ({ name, severity }));
const placeholder = (v) => data.placeholders.some((p) => v.toLowerCase().includes(p));

function entropy(s) {
  const chars = Array.from(s), counts = {};
  for (const c of chars) counts[c] = (counts[c] || 0) + 1;
  return -Object.values(counts).reduce((t, n) => t + (n / chars.length) * Math.log2(n / chars.length), 0);
}

function scanLine(line, lineNo) {
  if (line.includes(data.allow)) return [];
  const found = [];
  for (const { name, severity, re } of rules) {
    const m = re.exec(line);
    if (!m) continue;
    const value = name === 'Hard-coded password' ? m[2] : m[0];
    if (!placeholder(value)) found.push({ line: lineNo, rule: name, severity, value });
  }
  if (!found.length) {
    for (const m of line.matchAll(new RegExp(data.candidate, 'g'))) {
      if (entropy(m[1]) >= data.entropy && !placeholder(m[1])) {
        found.push({ line: lineNo, rule: 'High-entropy string', severity: 'LOW', value: m[1] });
        break;
      }
    }
  }
  return found;
}

// Splits where Python's str.splitlines() does.
export function splitLines(text) {
  const lines = text.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/);
  if (lines[lines.length - 1] === '') lines.pop();
  return lines;
}
export const scan = (text) => splitLines(text).flatMap((line, i) => scanLine(line, i + 1));
