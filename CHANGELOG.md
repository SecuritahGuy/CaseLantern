# Changelog

Notable changes to CaseLantern are recorded here. This project has not published a release.

## Unreleased

- Updated the sanitized M1 golden report: historical-retention uncertainty now appears under `limitations`; web source and field metrics carry per-location scope; the invalid-layout pseudo-metric and redundant event-source summary were removed.
- Tightened CI to verify the fetched SHA-256 commit, check gofmt, smoke-test a cgo-disabled executable on each OS, and run race tests in a separate cgo-enabled Linux job.

- Corrected M1 coverage to follow source outcomes and usable evidence counts independently from incident findings; moved historical-retention uncertainty to a separate report limitation.
- Reconciled complete web and preserved-event identities with indexed lookups, preserved incomplete events as weak, and removed pairwise finding scans. Added instant-based sorting and rendered material claims and warnings in HTML.
- Added M1 regression coverage and increasing-size import benchmarks.

- Clarified the content-driven, extensible product direction and documented that IIS is the first integration example while M1 remains IIS-only.
- Added a synthetic fixture shaped from pinned upstream property names to exercise source mappings without claiming a genuine-export test.
- Hardened source-copy reconciliation to retain timestamp, event ID, classification, and indicator disagreements; made empty file-evidence coverage visible.
- Reviewed field mappings against the pinned IIS Sentinel source snapshot; recorded verified details and remaining compatibility limits in `docs/UPSTREAM.md`.
- Added bounded strict JSON decoding, source identity and reconciliation, redacted advisory JSON/HTML rendering, coverage and disposition claims, and synthetic acceptance fixtures.
- Added Go tests, fuzz seeds, least-privilege cross-platform CI, operator documentation, and a sanitized golden report.
- Updated CI to initialize a SHA-256 checkout explicitly so runners can fetch this repository’s object format; made golden comparison newline-portable.
