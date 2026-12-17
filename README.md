# CaseLantern

CaseLantern is an offline incident-response system intended to load new advisory content and supported evidence sources through versioned data and provider mappings. The goal is one shared Go analyzer and report format that can grow across advisories, log formats, and operating systems without building a separate tool for every case.

IIS Sentinel is the first integration example, not the product boundary. The roadmap describes the planned path from imported IIS reports to declarative advisory packs, offline replay for additional log formats, native evidence providers, and independent verification. New content should be data-driven; reading a new raw format still requires a reviewed provider mapping, rather than guessing at arbitrary files.

## Current implementation

The current 0.6 development build imports legacy IIS Sentinel assessment JSON and the versioned saved Windows evidence contract, validates strict offline advisory packs, and replays IIS W3C and a documented custom NGINX JSON Lines format. All paths use the shared report model and redacted JSON/HTML renderer. M5 adds local `plan`, `receipt`, and `verify` commands, with no change execution. The M6 signed-content verifier checks offline Ed25519 bundles against an operator-controlled trust policy; the trust policy is external to the bundle. The Windows evidence path imports provider, origin, collection-time, capability, component, and source-reference provenance without treating the analyst's workstation as the evidence subject. A separate Windows PowerShell 5.1 collector is included for an approved disposable lab; it reports IIS service state and audit-channel availability, but does not read event history or change a host. See the [content distribution guide](docs/CONTENT_DISTRIBUTION.md), [Windows evidence guide](docs/WINDOWS_EVIDENCE.md), [roadmap](ROADMAP.md), [advisory pack guide](docs/ADVISORY_PACKS.md), and [pinned upstream field review](docs/UPSTREAM.md).

## Build and use

The build commands below require a source checkout and Go 1.27 or newer. If you extracted a release archive, start with the version or replay command. The archive includes the example inputs used below. The YAML and JSON Schema dependencies are pure Go; builds do not require cgo. Runtime validation and replay use the embedded schema and work offline.

```sh
go build -trimpath -o caselantern ./cmd/caselantern
./caselantern version
./caselantern validate --pack packs/iis-training/pack.yaml
./caselantern replay --pack packs/iis-training/pack.yaml --input reference/replay/iis.log --start 2026-12-16T00:00:00Z --end 2026-12-16T04:00:00Z --out ./demo-replay
./caselantern replay --pack packs/nginx-training/pack-v0.1.0.yaml --input reference/replay/nginx.jsonl --start 2026-12-16T01:42:19Z --end 2026-12-16T03:00:00Z --out ./demo-nginx
./caselantern replay --pack packs/nginx-training/pack-v0.2.0.yaml --input reference/replay/nginx.jsonl --start 2026-12-16T01:42:19Z --end 2026-12-16T03:00:00Z --out ./demo-nginx-peer-update
./caselantern import --input reference/iis/full.json --out ./demo-full
./caselantern import --input reference/iis/archives.json --out ./demo-archives
./caselantern import --input reference/evidence/windows-assessment-v1alpha1.json --out ./demo-windows-evidence
```

Windows PowerShell:

```powershell
go build -trimpath -o caselantern.exe ./cmd/caselantern
./caselantern.exe version
./caselantern.exe validate --pack packs/iis-training/pack.yaml
./caselantern.exe replay --pack packs/iis-training/pack.yaml --input reference/replay/iis.log --start 2026-12-16T00:00:00Z --end 2026-12-16T04:00:00Z --out .\demo-replay
./caselantern.exe replay --pack packs/nginx-training/pack-v0.1.0.yaml --input reference/replay/nginx.jsonl --start 2026-12-16T01:42:19Z --end 2026-12-16T03:00:00Z --out .\demo-nginx
./caselantern.exe replay --pack packs/nginx-training/pack-v0.2.0.yaml --input reference/replay/nginx.jsonl --start 2026-12-16T01:42:19Z --end 2026-12-16T03:00:00Z --out .\demo-nginx-peer-update
./caselantern.exe import --input reference/iis/full.json --out .\demo-full
./caselantern.exe import --input reference/iis/archives.json --out .\demo-archives
./caselantern.exe import --input reference/evidence/windows-assessment-v1alpha1.json --out .\demo-windows-evidence
```

The output path must not exist. Choose a trusted local parent directory. Reports are created with private permissions where supported. Exit codes are `0` for success (including partial coverage), `2` for usage or invalid input, and `3` for I/O or output conflicts. Help, pack validation, and replay are offline. Advisory packs are limited to 1 MiB, bounded YAML depth and node counts, and 128 checks. W3C replay streams logs up to 4 GiB, with a 1 MiB maximum physical line and a default 10,000 retained matching records (`--max-records` changes that cap without stopping the scan). RFC3339 window bounds require explicit offsets and are inclusive. Imported JSON accepts 32 MiB, 64 nested containers, and 100,000 source finding entries before reconciliation. Both formats reject ambiguous or unsupported structures. Imports hash original JSON bytes, and replay hashes the complete original log. Reports omit raw paths, request fields, user agents, and credentials.

The operator must select a regular input file on a trusted local filesystem and use a trusted output parent. Symbolic links at the input file itself are refused. Network mounts and platform-specific reparse behavior cannot be identified uniformly by Go, so avoid network paths and reparse points. Output-directory creation is exclusive and existing content is never overwritten.

## Change handoff and verification

M5 adds `plan`, `receipt`, and `verify` commands. Plans capture identity, applicability freshness, content/policy/evidence digests, blockers, ownership, recovery, and acceptance checks. Receipts remain external claims; verification requires fresh evidence. See the [change management guide](docs/CHANGE_MANAGEMENT.md) for synthetic JSON examples and the full command flow. No command applies a change.

## Read-only Windows export (PowerShell 5.1)

The collector is a separate script and does not require the Go binary on the Windows evidence host. Run it only on an explicitly approved disposable lab, with a new local destination. Its required switch is an operator attestation; it does not detect whether a host is disposable. The parent directory must already exist and be on a local drive.

```powershell
.\tools\windows\Export-CaseLanternEvidence.ps1 -ApprovedDisposableLab -OutputPath C:\CaseLantern\windows-export.json
```

The reviewed checks are deliberately narrow:

| Capability ID | Check and meaning | Component |
| --- | --- | --- |
| `windows.iis.service_state` | `Get-Service W3SVC`; records the service status only | `iis-w3svc` when the service can be observed |
| `windows.audit.security.channel_availability` | `Get-WinEvent -ListLog Security`; tests channel availability only | None |
| `windows.audit.system.channel_availability` | `Get-WinEvent -ListLog System`; tests channel availability only | None |

A completed channel check means CaseLantern could read the log settings at collection time. The service-state record remains visible as a configuration observation and does not trigger incident review. The collector does not inspect event records, estimate retention, or infer host protection. Errors are reduced to safe outcome and reason codes. It never includes machine/user names, host paths, raw event messages, or exception text, and it creates the destination exclusively rather than overwriting a file. Current checks are architecture independent; the interchange contract keeps `architecture_limited` distinct for future reviewed checks.

Import the saved file on the analysis workstation using the ordinary `caselantern import` command. Mocked Pester coverage runs under Windows PowerShell in CI and sends every generated fixture through the Go importer. An approved UTM lab export produced byte-identical Windows and macOS reports. The guest had no W3SVC result. A genuine upstream export and a live test on a host with IIS installed remain open. See the [Windows lab validation](docs/WINDOWS_LAB_VALIDATION.md).

## Report contract

See the [JSON contract](docs/JSON_CONTRACT.md), [import schema](docs/advisory-report-v1alpha1.schema.json), [saved Windows evidence schema](docs/windows-evidence-v1alpha1.schema.json), [replay schema](docs/advisory-replay-report-v1alpha1.schema.json), and [sanitized import sample](docs/sample-report.json). `read_as_reported` means usable source records were read; top-level coverage follows explicit per-source outcomes and counts, independently of finding matches. `limitations` keeps unknown historical retention separate from supplied evidence coverage. Replay counts field coverage against in-window rows and records physical line references, pack and input hashes, the analysis window, and total/retained/omitted matches. Missing telemetry, collection time, applicability, remediation, restart, and verification remain unknown. All current examples are synthetic.

## Development status

The [CVE-2026-136989 evaluation](docs/TOMCAT_ADVISORY_EVALUATION.md) records how the shared change workflow handled a different advisory with synthetic claims. For independent expected and received response records, use the [offline Tomcat response integrity import](docs/TOMCAT_RESPONSE_INTEGRITY.md). The research proposal YAML remains outside the production pack catalog.

The pinned upstream source review is documented, but no genuine export has been used for end-to-end compatibility certification. CI is configured for native tests and builds on Windows, Linux, and macOS, plus a separate cgo-enabled Linux race job. See the Actions results for the commit you plan to use. This repo has no published release. See [CHANGELOG.md](CHANGELOG.md) for progress.

Local release preparation targets all six Windows, Linux, and macOS amd64/arm64 combinations with `go run ./tools/release --out NEW-DIRECTORY`. It refuses a dirty worktree and an existing destination, builds from the pinned Git tree, creates cgo-free deterministic ZIP archives with checksums and build provenance, and smoke-tests the native target. Archives are unsigned and are not public releases. See the [platform support evidence matrix](docs/PLATFORM_SUPPORT.md).
