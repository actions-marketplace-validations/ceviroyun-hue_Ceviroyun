# PHP Security Scanner

A lightweight, self-hosted, read-only PHP security review assistant for cPanel and shared hosting. No database, Composer, external API, telemetry, or execution of scanned source.

**Version:** 1.0.0 (initial release candidate) · **Maintainer:** `ceviroyun` · MIT

[ Türkçe kurulum ve kullanım ](README.tr.md) · [Security policy](SECURITY.md) · [Test results](TEST-RESULTS.md)

## What it does

- Heuristic signatures for potential web shells, obfuscation, unsafe direct input in SQL, output, includes, deserialization and uploads.
- Detects possible embedded credentials and PHP code in image-like files; reports rule IDs and line numbers, never the matched source or credential value.
- SHA-256 file integrity comparison with an explicitly trusted baseline: new, modified and missing files.
- World-writable file detection, bounded local traversal, no symbolic-link following, no automatic remediation.
- Responsive TR/EN dashboard, severity filters, private JSON reports and CLI scanning.
- Password hashing, server-side sessions, timeouts, CSRF validation, login throttling, HTTPS-only web access.

This tool does **not** prove that a website is secure or that a finding is exploitable. It is a regex-based triage aid, not a malware signature feed, runtime antivirus, full data-flow analyzer, HTTP vulnerability scanner or dependency audit. Review results manually. There is no fabricated security score.

## Requirements

- PHP 8.1+ with session, PCRE, JSON, hash, SPL and standard filesystem support. Prefer a PHP version still receiving security updates.
- Linux/cPanel with Apache or compatible hosting, HTTPS, PHP file permissions and a private directory outside **all** served document roots.
- cPanel Terminal or SSH for the recommended setup. If unavailable, create the password hash on a trusted PHP CLI elsewhere and use the example configuration.
- HTTPS termination must cause PHP to receive a trusted `HTTPS=on` indication; the app does not trust arbitrary forwarded headers.

## Install on cPanel

1. Select PHP 8.1+ in MultiPHP Manager. Enable HTTPS.
2. Extract the ZIP locally. Upload **only the contents of** `public/` to the target account's `public_html/scanner/`.
3. Upload the contents of `private/` to `/home/CPANEL_USER/php-security-scanner-private/` (a sibling of `public_html`, *not* inside it). The resulting structure must look like:

```
/home/CPANEL_USER/
├── php-security-scanner-private/
│   ├── src/
│   ├── bin/
│   ├── config.example.php
│   ├── config.php            # generated in next step
│   └── data/                # generated at runtime
└── public_html/
    └── scanner/
        ├── index.php
        ├── style.css
        └── .htaccess
```

4. From cPanel Terminal (replace CPANEL_USER and the username):

```sh
cd /home/CPANEL_USER/php-security-scanner-private
chmod 700 .
php bin/install.php /home/CPANEL_USER/public_html admin
```

The installer creates a random 36-character password and saves only its hash. Copy the displayed password directly to a password manager. Do not send it to GitHub, a chat or public logs. Installation never changes an existing config. Where the default CLI PHP is older than 8.1, select the compatible EA-PHP CLI binary provided by your host.

5. Open `https://YOUR-DOMAIN/scanner/`, sign in and run a scan. The UI defaults to Turkish. Press EN to change language. Only accept the baseline after comparing files against independently verified clean copies.

The default path assumes the layout shown. A custom layout can set the trusted server environment variable `PSS_PRIVATE_DIR` to the absolute private directory. Add the actual installed public scanner directory to `config.php`'s `exclude` array so CLI and web scans have identical scope. The web UI also excludes itself automatically. Never put the private folder or its backup archives in a document root. Restrict the panel to trusted IPs or additional host authentication if possible.

### Without Terminal

On a trusted computer with PHP CLI, run the provided installer locally against an existing directory, save its generated password, then update the generated config's `scan_root` and `exclude` to the server paths. Alternatively generate your own password/hash locally using a secure method and configure it via `config.example.php`. Upload `config.php` to the private directory with mode 600. Alternatively generate your own password/hash locally using a secure method and configure it via `config.example.php`. Do not use online password-hash generators. If the hosting PHP user cannot read private files due to restrictive hosting settings, ask the host to adjust private access, not web exposure.

### CLI

```sh
cd /home/CPANEL_USER/php-security-scanner-private
php bin/scan.php scan
# Only after independently verifying that the site files are clean:
php bin/scan.php baseline --trusted
```

Reports and reference hashes are stored in private `data/`. Keep that directory private (0700); files are created with 0600. CLI outputs JSON with relative filenames, not source text. Do not publish reports; filenames and findings are sensitive. Only the latest report and baseline are retained.

## Scan scope and limits

Defaults: 5,000 visited files; 2 MiB per file; 12 seconds for web (60 seconds minimum for CLI). Configure in private `config.php`. The traversal skips symlinks, nonregular files, oversized files, explicit exclusions, `.git`, `vendor` and `node_modules` directory trees. Signature analysis applies primarily to PHP and recognized text files; hashing covers the other readable regular files within limits. A report has separate visit/hash/skip/error counts, and lists up to 2,000 findings. One matching line per rule per file is recorded; counters include matches omitted by the list cap. A completed traversal is not full coverage. Partial scans do not infer deletions, and incomplete or truncated scans cannot become baselines. A baseline covers only files successfully hashed; files exceeding limits cannot be compared. Changing the root, exclusions or per-file byte limit invalidates the baseline.

Do not scan an account-wide or shared directory that you do not control. Restrict PHP filesystem access at the OS/hosting layer. Scanning active sites can see concurrently changing files, so the report is not a filesystem snapshot. A hostile process with write access to the scanner's private directory or changes during traversal is outside this tool's threat model. Back up the site and have a qualified person inspect suspected compromise. No clean-up actions are included.

## Tests

```sh
php tests/run.php
find private public tests -name '*.php' -print0 | xargs -0 -n1 php -l
```

See [TEST-RESULTS.md](TEST-RESULTS.md) for actual results and limitations. GitHub Actions workflow tests native PHP on push/pull request after publication; it has not run yet.

## Contributing

Open an issue with a synthetic fixture, expected rule ID and a description of the false positive or missing detection. Never share credentials, private customer data or live web shells. Pull requests are welcome; run the local test suite first. License: MIT.

Authentication design guidance: [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) and [CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). This is not an OWASP certification or audit.
