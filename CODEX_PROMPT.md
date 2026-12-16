# Build CaseLantern in Go

Act as the lead Go engineer for this defensive, open-source incident response project. Implement the first working release candidate in the current project workspace. Write the code, tests, CI configuration and operator documentation. Run the acceptance checks and repair failures you can reproduce. A design document alone is insufficient.

## Assignment and naming

Use **CaseLantern** as the working product name, `caselantern` as the executable and `github.com/SecuritahGuy/caselantern` as the default Go module for a fresh, uninitialized project. If I supply a different name, use it consistently in the module, CLI, examples, help and documentation. Respect an existing project module path. Do not embed the brand in durable evidence identifiers.

Read applicable AGENTS.md files, inspect the current tree, remotes and working changes, then read ROADMAP.md and reference/README.md if present. Preserve unrelated work. Work in the new project only. If the selected repository is IIS Sentinel itself, leave it unchanged and use a separate new workspace if available. Do not create a remote, push, publish a release or run a live assessment as part of this assignment.

**Complete M1 only.** The purpose is to let an analyst on Windows, Linux or macOS turn an existing IIS Sentinel JSON export into an accurate, redacted offline report. The longer-term framework will use declarative YAML, shared Go analysis, native providers, human-approved remediation and independent verification. Prevent those later features from expanding this first assignment.

## Upstream contract

The read-only reference is [SecuritahGuy/IIS-Sentinel-CVE-2026-142748 at e6fad2aa](https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748/commit/e6fad2aa809e9033d620a0d7f9cb2b640952e28e1e84b87ffcc3b115f103bc88). Inspect the two invocation scripts, Find-IISCompromise, Find-IISEventEvidence, Get-IISFileEvidence, Get-IISDisposition, Test-IISRestartEvidence and Export-IISAssessment under src when accessible. Record what you verified. The handoff includes synthetic, reduced examples so upstream access is optional for M1. Do not rely on the upstream default branch staying unchanged.

Support exactly two input families. Recognize the string SchemaVersion plus the expected structure. Require a valid CollectedAtUtc timestamp and validate the types of consumed fields. Treat missing optional coverage as unknown. Avoid inferring values from the analyst machine.

- **1.5 full assessment.** Consume CompromiseAssessment.Locations[].Findings and CompromiseAssessment.Findings, HttpErrAssessment.Findings, WindowsEventAssessment.Findings, and FileEvidence.Files with IndicatorStatus equal to Match. Import coverage, errors as safe reason codes, catalog status/date, PatchCompliance.Applicability.Checks, RemediationDispositions, RestartEvidence and IncidentDisposition. Preserve imported judgments as source claims. Avoid counting IncidentDisposition.Signals as additional records.
- **1.0 preserved EVTX hunt.** Require WindowsEventAssessment.SourceMode equal to PreservedEVTX. Consume its Findings and per-archive Coverage. A missing asset, servicing state or configuration remains unknown. Do not open EVTX files or any other referenced path.

If the ZIP was not supplied, create equivalent synthetic fixtures from the cases below. Include empty arrays and nullable fields. Distinguish a null field from a zero value where the distinction matters. Never silently accept an unknown version, conflicting structural markers or non-object document.

## Deliver a narrow CLI

Use idiomatic Go with the standard library for M1. Select an available, supported stable Go release. Document the minimum supported toolchain. Keep the normal build free of cgo. Use a thin cmd/caselantern package and focused internal packages for import, the normalized report and rendering. Keep dependencies one-way. Avoid speculative plugin frameworks, databases, network services and stubs for later commands.

```sh
go build -trimpath -o caselantern ./cmd/caselantern
./caselantern version
./caselantern import --input reference/iis/full.json --out ./demo-full
./caselantern import --input reference/iis/archives.json --out ./demo-archives
```

Also provide Windows PowerShell equivalents in README.md. Help and version must work offline. Treat --out as a fresh directory under a trusted operator-controlled parent. Produce report.json and report.html. Write a brief safe summary on stdout, sanitized diagnostics on stderr. Exit 0 when reports were produced, including partial coverage and leads. Exit 2 for usage, malformed or unsupported input, and 3 for I/O or output conflicts. Document the contract. No color or interactive prompts are required.

## Correctness rules

1. Parse with strict bounds. Start with a documented 32 MiB input cap, 64 nesting levels and 100,000 source finding entries before reconciliation. Fail clearly on limit violations. Reject duplicate keys at any depth, ambiguous case variants of consumed keys, invalid UTF-8, trailing JSON values and invalid required timestamps. Accept an initial UTF-8 BOM while hashing the original bytes. Preserve integers exactly, including values above 2^53. Normalize event timestamps to UTC. Handle fractional seconds from .NET.
2. Compute SHA-256 over the bytes actually imported. Store the original report digest separately from any evidence digest the source reports. A legacy pathname does not prove a file hash. Reference original findings using stable JSON Pointers into the source document and deterministic local aliases. Do not export raw paths.
3. For web evidence use source family, exact source file identity and line number within this import. For events use source family, archive identity or live source scope, channel and exact record ID. For file findings use source file identity and reported digest when present. Keep distinct archives separate even with identical record IDs. With incomplete keys keep observations separate and mark weak identity. Sort deterministically. Never deduplicate by timestamp, IP or indicator alone.
4. Merge aggregate and per-location copies, retaining all distinct classifications, indicator IDs and original references. Flag source_disagreement and retain the union when representations disagree. Preserve missing telemetry, unreadable sources, malformed records, missing fields, skipped sources and truncation per source. Distinguish a source limit from a report display limit.
5. Emit a versioned JSON object with schema set to advisory-report/v1alpha1. Include engine version, source kind and schema, input_sha256, source collection time, available event windows, catalog metadata, unique_records, findings, per-source coverage, reason codes, incident, applicability, change, restart and verification. Include supporting counts and denominators. Use strings for event record IDs. Document the field types and enums with a machine-readable schema. Do not serialize unfiltered source objects.
6. Use top-level coverage values unavailable, partial or read_as_reported. No usable source evidence yields unavailable. Otherwise any material gap yields partial. A read of supplied material cannot establish full historical retention. Use incident values review_required for leads or an upstream investigation requirement and undetermined otherwise. A baseline observation or a later reboot cannot verify active remediation. Do not convert missing baseline evidence into a confirmed vulnerability. Use unknown for unsupported conclusions. Never let a change receipt close an incident.
7. Render standalone HTML from the same normalized object using html/template. Lead with investigation status, coverage gaps and next steps. Follow with a timeline of records, field counts and ratios, servicing and restart evidence, verification needs and source references. Make it readable on mobile and in print. Keep it script-free and asset-free with embedded styles, semantic headings, accessible tables and a restrictive content security policy. Never include hidden raw input.
8. Treat inputs as untrusted. Use a positive allowlist for exported values and safe codes for unknown values. Exclude hostnames, raw paths, free-form errors, request strings, credentials, command lines and raw vendor text. No telemetry, subprocesses, elevation or network requests at runtime. Read only the explicit local regular input, reject direct links and special files, avoid reparse points and network paths where detectable, and document filesystem assumptions. Use fresh private output and exclusive creation. Never overwrite existing files. On failure avoid leaving apparently complete results, and never remove pre-existing content.

## Acceptance tests

Use the fixtures in reference/iis and expected.json if bundled. Keep the expected outcomes independent of the implementation. Add automated tests that exercise the CLI as well as unit tests.

| Case | Required outcome |
|---|---|
| Full report with duplicate IIS finding | One unique record, two source references, user agent coverage 3/6, unavailable Sysmon, pending restart, partial coverage, verification unknown |
| Preserved archives with identical record IDs | Two distinct records, decimal string 9007199254740993 preserved, no inferred host facts |
| No usable events and unavailable catalog | Zero records, unavailable coverage, undetermined incident |
| Aggregate line 7 versus location line 5 | Both records retained, source_disagreement present |
| Truncated archive | Two records retained, partial coverage, source_truncated present |
| Unknown schema or duplicate keys | Exit 2 and no successful report |
| Existing destination containing a marker file | Exit 3, marker unchanged |

Also test HTTPERR-only and file-only leads, missing references, nulls, unknown optional fields, BOM handling, oversized inputs, HTML metacharacters, invalid timestamps and truncated JSON. Assert that PRIVATE_FIXTURE_DO_NOT_EXPORT cannot appear in either output or diagnostics. Verify safe handling of unexpected text even in allowed fields. Confirm unchanged input digests after import. Add deterministic golden results and fuzz seeds for the decoder. Test all supported operating systems in CI. Keep sample reports synthetic.

## Completion

- Run formatting checks, go vet ./..., go test ./... and a normal build with CGO_ENABLED=0. Run race tests separately on a supported host with cgo enabled. Verify the two example commands and refusal to overwrite.
- Configure least-privilege GitHub Actions for Windows, Linux and macOS. Pin third-party actions to verified immutable revisions. Distinguish a workflow definition, successful cross-compilation and an actual native test pass. Do not invent passing results or dependency revisions.
- Include a short README, SECURITY.md, JSON contract, sanitized sample report and a decision note explaining the single shared Go implementation and the limitations of historical imports. Keep any existing license. Leave new license selection to the owner.
- Summarize implemented files, commands and actual outcomes, limitations and the first remaining acceptance gap. If something cannot run, give the precise blocker and complete all independent checks. End after M1. Do not start native collection or remediation.
