# Test results / Test sonuçları

Tested 13 December 2026. PHP ran through the PHP-WASM CLI runtime installed temporarily for verification; no runtime dependency is included in the release ZIP. The package itself is standard PHP.

| Runtime | Automated checks | Status |
|---|---:|---|
| PHP 8.1.34 | 37/37 | Passed |
| PHP 8.2.36 | 37/37 | Passed |
| PHP 8.3.37 | 37/37 | Passed |
| PHP 8.4.28 | 37/37 | Passed |
| PHP 8.5.13 | 37/37 | Passed |
| PHP 8.1.34 controller (CLI simulation) | 12/12 | Passed |
| PHP 8.1.34 syntax lint | 10/10 files | Passed |
| PHP 8.5.13 syntax lint | 10/10 files | Passed |

The controller simulation ran the actual application with synthetic request variables and real PHP sessions, exercised installer password generation, login, session regeneration, unauthorized actions, CSRF rejection, scans, JSON export, baseline confirmation and persistence, localization, logout. It does not test actual HTTP transport, headers or cookie delivery. Unit tests used synthetic, non-executed fixture source, a temporary site directory and private data. No user site was scanned.

Two early assertions failed because a permission finding was counted as a code finding in the clean-source test, and the line-number assertion incorrectly inspected permission findings that do not have source lines. Those assertions were corrected, and the final runs above passed.

**Not verified:** live cPanel deployment, end-to-end HTTPS/browser/cookie behavior, production load, independent security audit, or live GitHub Actions CI. A local PHP-WASM web server could not be reached by curl in this environment. The local Chromium executable was unavailable, so mobile/desktop visual browser validation could not be completed; the stylesheet uses responsive breakpoints and the HTML controller output was verified. Do not deploy to production before a staging review.

Reproduce on native PHP:

```sh
php tests/run.php
python3 tests/controller.py
find private public tests -name '*.php' -print0 | xargs -0 -n1 php -l
```

For full console output from these test runs, see `tests/results.txt`. The supplied GitHub Actions workflow is ready to run after publication, but no remote repository has been created or modified.
