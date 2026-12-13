# Security policy

This project is an initial release candidate. Report a suspected vulnerability privately through the repository's private vulnerability reporting feature if the owner enables it. If unavailable, ask the maintainer for a private reporting channel without revealing technical details publicly. Never include real credentials or customer data.

Use only on authorized local files. Do not expose private configuration, sessions, baselines or reports. Keep PHP and hosting patched. Run the panel behind HTTPS; prefer an additional access restriction. The rate limiter limits ordinary repeated login failures but an adversary can intentionally exhaust limits; it is not denial-of-service protection. Rotate credentials after confirmed exposure. Remove the public directory if you no longer need the panel.

No production audit or cPanel deployment was performed for this release. Review configuration and test on a staging copy before deployment.
