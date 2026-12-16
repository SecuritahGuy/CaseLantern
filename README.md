# CaseLantern

CaseLantern is an offline incident-response system intended to load new advisory content and supported evidence sources through versioned data and provider mappings. The goal is one shared Go analyzer and report format that can grow across advisories, log formats, and operating systems without building a separate tool for every case.

IIS Sentinel is the first integration example, not the product boundary. The roadmap describes the planned path from imported IIS reports to declarative advisory packs, offline replay for additional log formats, native evidence providers, and independent verification. New content should be data-driven; reading a new raw format still requires a reviewed provider mapping, rather than guessing at arbitrary files.

## Current implementation

The current 0.1 M1 build imports exactly two IIS Sentinel JSON families: schema 1.5 full assessments and schema 1.0 preserved EVTX hunt exports. It produces redacted JSON and standalone HTML advisory reports. It does not yet load arbitrary advisory packs or raw log formats, collect evidence, inspect referenced paths, assess the analyst workstation, or verify remediation. See the [roadmap](ROADMAP.md) for planned milestones and the [pinned upstream field review](docs/UPSTREAM.md) for what has been checked so far.

## Build and use

Go 1.27 or newer is required to build. The ordinary build uses only the Go standard library and does not require cgo.

```sh
go build -trimpath -o caselantern ./cmd/caselantern
./caselantern version
./caselantern import --input reference/iis/full.json --out ./demo-full
./caselantern import --input reference/iis/archives.json --out ./demo-archives
```

Windows PowerShell:

```powershell
go build -trimpath -o caselantern.exe ./cmd/caselantern
./caselantern.exe version
./caselantern.exe import --input reference/iis/full.json --out .\demo-full
./caselantern.exe import --input reference/iis/archives.json --out .\demo-archives
```

The output path must not exist. Choose a trusted local parent directory. Reports are created with private permissions where supported. Exit codes are `0` for a produced report (including partial coverage), `2` for usage or invalid input, and `3` for I/O or output conflicts. Help and version are offline. The reader accepts at most 32 MiB, 64 nested containers, and 100,000 source finding entries before reconciliation. It rejects duplicate keys, case-ambiguous keys, invalid UTF-8, invalid JSON, and invalid required collection timestamps. It hashes original bytes (including a BOM), preserves large event IDs as decimal strings, and never opens paths referenced inside the JSON. Untrusted values are omitted or replaced by safe codes.

The operator must select a regular input file on a trusted local filesystem and use a trusted output parent. Symbolic links at the input file itself are refused. Network mounts and platform-specific reparse behavior cannot be identified uniformly by Go, so avoid network paths and reparse points. Output-directory creation is exclusive and existing content is never overwritten.

## Report contract

See the [JSON contract](docs/JSON_CONTRACT.md), [machine schema](docs/advisory-report-v1alpha1.schema.json), and [sanitized sample](docs/sample-report.json). `read_as_reported` means usable source records were read; the top-level coverage is derived from explicit per-source outcomes and counts, never from a finding match or a source-mode label alone. `limitations` keeps unknown historical retention separate from coverage of the supplied evidence. Field coverage reports only observed client IP and user-agent counts, scoped to each source location. Missing telemetry and verification remain unknown. All current examples are synthetic.

## Development status

The pinned upstream source review is documented, but no genuine export has been used for end-to-end compatibility certification. CI is configured for native tests and builds on Windows, Linux, and macOS, plus a separate cgo-enabled Linux race job. The workflow configuration is not itself a pass; the latest observed cross-platform pass remains commit `10354a6`, before the current local changes. This repo has no published release. See [CHANGELOG.md](CHANGELOG.md) for progress.
