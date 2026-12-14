# Changelog

## 1.4.0-beta.2 — Priority-preserving reports

- Fixed the bounded finding list to keep higher-severity indicators visible after the 2,000-detail limit is reached, without changing full counts or the limited flag.
- Added a 2,002-file inert regression fixture, including a late high-severity indicator.
- Updated the GitHub Marketplace and Packagist installation instructions; external adoption remains unverified.

## 1.4.0-beta.1 — Integration preview

- Added a standalone read-only CLI for downstream projects with summary-only output by default and optional private JSON output.
- Added a reusable composite GitHub Action with workspace containment and severity thresholds.
- Added Composer package metadata and cross-version integration tests.
- Added bilingual integration instructions. Packagist registration and external adoption are not yet confirmed.

## 1.3.0

- Added text-only PHP/Apache configuration indicators C001–C006.
- Added bounded 30-entry private scan history and comparable count deltas.
- Added CLI monitor mode with path-free alerts suitable for optional hosting cron mail.
- Added configuration, history and scheduled monitor regression tests.

## 1.2.0

- Added M009–M012 log-like file PHP markers, image header checks, unexpected file types and suspicious double extensions.
- Added M006–M008 web shell name, marker and combined-signal heuristics; synthetic regression tests.
- Added opt-in Composer lock advisory refresh via OSV, with optional CISA KEV matching.
- Added TR/EN advisory panel, private cache, freshness and lockfile-change checks, JSON export.
- Added synthetic advisory and controller regression tests. No active exploit execution.

## 1.1.0

- Added direct user-input filesystem rule (S006) and unquoted dotenv secret rule (K003).
- Added case-insensitive PHP tag checks for image-like files.
- Added regression tests and Turkish-first README.
- Updated documentation with verified 1.0.0 GitHub CI history.

## 1.0.0 — Initial release candidate

- Local static security scanning and secret indicators
- File integrity, private JSON storage and authenticated bilingual dashboard
- CLI installer and scanner
- Tests, documentation, MIT license and GitHub Actions template
