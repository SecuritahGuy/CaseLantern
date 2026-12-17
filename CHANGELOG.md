# Changelog

Notable changes to CaseLantern are recorded here. This project has not published a release.

## Unreleased

- Confirmed equivalent Windows, macOS, and Linux reports for the same approved private lab export using analyzer revision f2b3833.

- Explain Tomcat pairing gaps and same-record lifecycle context in reports, preserve the documented example in archives, and test baseline linkage and input limits.

- Added a versioned offline Tomcat response integrity import with coverage counts, paired source references, and redacted JSON and HTML reports.

- Documented a synthetic Tomcat advisory evaluation. The shared change workflow handled reviewed claims, and the CLI rejected unsupported proposal and raw evidence formats.

- Documented an approved Windows lab export and byte-identical Windows and macOS import reports, with the unavailable IIS service check retained as a coverage gap.

- Check receipt, observation, and boot timelines against the evaluation clock. Report the evaluated plan and observation digests separately from provider claims and keep outstanding restart status visible.
- Require explicit restart and revocation booleans, validate content version floors, and report the exact ZIP digest and evaluation time.
- Build release archives from the pinned Git tree. Include the documented synthetic inputs and exclude ignored local files.
- Keep routine Windows service observations out of incident review status. Run the mocked collector suite under Pester 5 and require all discovered tests to pass. Run Linux race tests independently of the platform matrix. Each CI checkout fetches the commit that triggered the run so a later push cannot change its source.

- Require an attached assessment's original-byte digest to match the plan evidence digest before adding its findings to a change report.

- Enforced LF checkout for Go source files so Windows formatting checks see the same source bytes as other platforms; reference fixtures and advisory packs retain their committed bytes across checkouts.

- Added local release preparation for six OS/architecture targets with clean-tree provenance, cgo-free builds, deterministic ZIP packaging, per-archive SHA-256 sums, and a native executable smoke check. The archives are unsigned; no release was published.

- Started M6 with offline Ed25519 verification for signed content ZIP bundles, external operator trust policies, expiration and revocation-freshness checks, downgrade floors, strict bounded archive membership and digest validation. No keys are bundled and no extraction or remediation occurs. Provider expansion remains unprioritized pending a concrete user-demand signal.
- Bumped the unreleased development CLI version to 0.6.0 as M6 work began; no 0.6.0 release has been published.

- Added local `plan`, `receipt`, and `verify` workflows with strict bounded JSON contracts, freshness and identity gates, external claim provenance, item-level outcomes, restart-aware verification, and shared report rendering. No apply operation is provided. Bumped the CLI to 0.5.0.

- Added a separately invoked, Windows PowerShell 5.1 read-only collector for IIS service state and audit-channel availability, plus mocked Pester tests that verify synthetic exports through the Go importer.

- Fixed the Windows CI formatting check to normalize Go tool path separators before checking for unformatted files.

- Corrected Windows evidence reports to retain check attribution, mark incomplete identity weak, reconcile duplicate records with indexed source identity, preserve conflicting claims, reject unsafe numeric identifiers and findings beyond observed record coverage. Updated schemas and interpretation guidance, including a distinct architecture-limited outcome.

- Added the offline `windows-evidence/v1alpha1` saved-assessment import path through the existing `import` command and shared report renderer. Added embedded strict schema validation, per-capability outcome and coverage reporting, origin/provider/time provenance, stable components, source references, lossless event ID strings, and a synthetic Windows-origin fixture. Bumped the CLI version to 0.4.0.
- Reviewed M3 fixture bytes and synthetic replay profiles in `docs/M3_REVIEW.md`; corrected the handoff measurement discrepancy, pinned fixture bytes across checkouts, and left the adoption decision open without a comparable baseline.
- Added a second NGINX training definition (`0.2.0`) that changes only the peer indicator, plus expected output for the same input bytes. The existing `0.1.0` pack and JSONL fixture are unchanged; both definitions run with the same CLI binary.
- Added the custom NGINX JSON Lines provider using the existing typed matcher, coverage model, replay report schema, and HTML renderer. Added duplicate-key/trailing-value/type handling, strict per-line recovery, JSON Lines privacy and coverage tests, a normalized expected-results manifest, and synthetic replay documentation.
- Added version 0.3.0, validated provider/review pairings for IIS and NGINX, and a content-only test harness that enumerates versioned NGINX training packs without embedding advisory values in Go code.
- Added a dependency-free synthetic replay measurement script for row count, input size, elapsed time, and peak child RSS on macOS/Linux.
- Added strict offline `advisory/v1alpha1` YAML packs and the `validate` command, plus streaming IIS W3C replay with explicit RFC3339 windows, typed IP/user-agent matching, complete input hashing, record-retention caps, evidence coverage, and physical line provenance.
- Added a replay report variant through the shared report model and HTML renderer, a local JSON schema, an IIS training pack, migration guidance, parser/replay regression tests, and fuzz seeds. The synthetic IIS replay fixture reports 6 in-window rows, 1 outside-window row, 2 matching records, and 3 check hits.
- Bumped the engine CLI version to 0.2.0 and added the pure-Go `go.yaml.in/yaml/v4` dependency for bounded strict YAML parsing.
- Added the pure-Go JSON Schema validator `github.com/santhosh-tekuri/jsonschema/v6` (Apache-2.0) to validate packs against the embedded local schema with remote loading disabled; updated the sanitized import sample to report engine version 0.2.0.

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
