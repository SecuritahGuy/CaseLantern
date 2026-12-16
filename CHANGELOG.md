# Changelog

Notable changes to CaseLantern are recorded here. This project has not published a release.

## Unreleased

- Clarified the content-driven, extensible product direction and documented that IIS is the first integration example while M1 remains IIS-only.
- Added a synthetic fixture shaped from pinned upstream property names to exercise source mappings without claiming a genuine-export test.
- Hardened source-copy reconciliation to retain timestamp, event ID, classification, and indicator disagreements; made empty file-evidence coverage visible.
- Reviewed field mappings against the pinned IIS Sentinel source snapshot; recorded verified details and remaining compatibility limits in `docs/UPSTREAM.md`.
- Added bounded strict JSON decoding, source identity and reconciliation, redacted advisory JSON/HTML rendering, coverage and disposition claims, and synthetic acceptance fixtures.
- Added Go tests, fuzz seeds, least-privilege cross-platform CI, operator documentation, and a sanitized golden report.
- Updated CI to initialize a SHA-256 checkout explicitly so runners can fetch this repository’s object format; made golden comparison newline-portable.
