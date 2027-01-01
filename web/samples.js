// Made-up keys, joined when the page runs so no scanner (ours or GitHub's) ever sees a whole key in this file.
const j = (...parts) => parts.join('');
export const leaky = [
  '# settings for my online shop',
  j('AWS_KEY = "', 'AKIA', 'Q3EGR7T2WMX9KD5P', '"'),
  j('DATABASE_URL = "', 'postgres', '://admin:', 'Tr0ub4dor', '@db.internal/shop"'),
  'API_KEY = os.environ["API_KEY"]  # this is the safe way',
  j('ADMIN_PASSWORD = "', 'Winter', '2026', '!Lion', '"'),
  j('GITHUB = "', 'ghp', '_', 'k2Jf9Qm4Xv7Lw1Rb8Nc3Td6Hy5Gs0Pz2Ua4E', '"'),
].join('\n');
export const safe = [
  '# settings for my online shop',
  'DEBUG = False',
  'AWS_KEY = os.environ["AWS_KEY"]',
  'DATABASE_URL = os.environ["DATABASE_URL"]',
  'password = "your_password_here"  # only a placeholder',
].join('\n');
