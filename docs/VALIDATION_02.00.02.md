# Validation for 02.00.02

Run `npm ci --ignore-scripts`, `npm audit --audit-level=high`, and `CHROME_BIN=/path/to/chrome npm run validate` on the patch commit. The Security validation workflow preserves its full output and built distribution. The CodeQL workflow preserves its SARIF report. The security release workflow checks the completed CI, CodeQL, and Pages runs for the same source commit before publishing.

The passphrase tests cover manually selected words, generator provenance and repeated token patterns. Browser tests check masking, explicit reveal, loss of the entropy estimate after an edit, and spellcheck settings. Recipient tests exercise valid interoperability and rejection of incorrectly sized envelope segments. Native OS dialogs and independent cryptographic review are tracked separately in issue #13.

Local validation passed 98 Node tests and 11 real Chromium workflows on December 7, 2026. The locked npm audit reported zero known vulnerabilities. These results cover the local source, with hosted results recorded separately in GitHub Actions.
