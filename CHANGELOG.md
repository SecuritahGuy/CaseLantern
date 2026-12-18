# Changelog

## Unreleased

- Added an offline, local Node.js version review driven by a separately versioned YAML advisory, including CVE-2026-143945.

- Documented isolated offline candidate checks on Linux and macOS ARM64.

- Verify downloaded candidate bytes and qualification inputs against candidate records; preserve prior candidate evidence.

- Added release-candidate supply-chain documentation and artifact generation procedures.

- Hardened case replay rejection precedence, summary validation, and evidence index presentation; added a dependency inventory and release-readiness assessment.

- Added offline case replay for explicitly scoped advisory mappings, preserving separate evidence reports and visible missing inputs.

- Added optional advisory maps that bind one selected pack by original-byte digest to a versioned advisory identity.

- Made the advisory pack schema portable across JSON Schema implementations and added per-check assessable evidence and pack provenance to replay reports.

- Clarified the intended content-driven advisory system and the current supported evidence capabilities.

- Import saved IIS Sentinel assessments, Windows evidence, and Tomcat response integrity records into redacted JSON and HTML reports with source references, provenance, coverage gaps, and lossless event identifiers.
- Validate offline advisory packs and replay IIS W3C and custom NGINX JSON Lines logs with bounded processing, typed matching, input digests, coverage, and retained-match counts.
- Export narrow read-only Windows lab evidence with a separate PowerShell 5.1 collector. Unavailable checks remain visible.
- Create local change plans and review external receipts and fresh verification claims. Attached assessments must match the plan digest. Claims remain unauthenticated and verification does not close investigation leads.
- Verify offline signed content bundles with an operator-controlled trust policy, explicit revocation status, expiry, version floors, and file digests.
- Build unsigned local archives from committed source with checksums and build provenance. Platform and lab evidence is documented separately.
