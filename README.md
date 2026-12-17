# CaseLantern

CaseLantern is an offline incident-response system intended to load new advisory content and supported evidence sources through versioned data and provider mappings. The goal is one shared Go analyzer and report format that can grow across advisories, log formats, and operating systems without building a separate tool for every case.

IIS Sentinel is the first integration example, not the product boundary. The roadmap describes the planned path from imported IIS reports to declarative advisory packs, offline replay for additional log formats, native evidence providers, and independent verification. New content should be data-driven; reading a new raw format still requires a reviewed provider mapping, rather than guessing at arbitrary files.

## Current implementation

The current 0.4 build imports legacy IIS Sentinel assessment JSON and the versioned saved Windows evidence contract, validates strict offline advisory packs, and replays IIS W3C and a documented custom NGINX JSON Lines format. All paths use the shared report model and redacted JSON/HTML renderer. The Windows evidence importer carries provider, origin, collection-time, capability, component, and source-reference provenance without treating the analyst's workstation as the evidence subject. It reports unavailable checks explicitly. It does not collect evidence or change a host. See the [Windows evidence guide](docs/WINDOWS_EVIDENCE.md), [roadmap](ROADMAP.md), [advisory pack guide](docs/ADVISORY_PACKS.md), and [pinned upstream field review](docs/UPSTREAM.md).

## Build and use

Go 1.27 or newer is required to build. The YAML and JSON Schema dependencies are pure Go; builds do not require cgo. Runtime validation and replay use the embedded schema and work offline.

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

## Report contract

See the [JSON contract](docs/JSON_CONTRACT.md), [import schema](docs/advisory-report-v1alpha1.schema.json), [saved Windows evidence schema](docs/windows-evidence-v1alpha1.schema.json), [replay schema](docs/advisory-replay-report-v1alpha1.schema.json), and [sanitized import sample](docs/sample-report.json). `read_as_reported` means usable source records were read; top-level coverage follows explicit per-source outcomes and counts, independently of finding matches. `limitations` keeps unknown historical retention separate from supplied evidence coverage. Replay counts field coverage against in-window rows and records physical line references, pack and input hashes, the analysis window, and total/retained/omitted matches. Missing telemetry, collection time, applicability, remediation, restart, and verification remain unknown. All current examples are synthetic.

## Development status

The pinned upstream source review is documented, but no genuine export has been used for end-to-end compatibility certification. CI is configured for native tests and builds on Windows, Linux, and macOS, plus a separate cgo-enabled Linux race job. The workflow configuration is not itself a pass; the latest observed cross-platform pass remains commit `10354a6`, before the current local changes. This repo has no published release. See [CHANGELOG.md](CHANGELOG.md) for progress.
