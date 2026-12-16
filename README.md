# CaseLantern

CaseLantern imports an existing IIS Sentinel JSON export and creates a redacted offline advisory report. M1 supports IIS Sentinel schema `1.5` full assessments and `1.0` preserved EVTX hunt exports. It does not collect evidence, inspect referenced files, assess the analyst workstation, or verify remediation.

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

See [JSON contract](docs/JSON_CONTRACT.md), [machine schema](docs/advisory-report-v1alpha1.schema.json), and the [pinned upstream field review](docs/UPSTREAM.md). The report is an advisory summary of claims in the imported file. `read_as_reported` means the supplied material was read; it does not establish historical completeness. Missing telemetry and verification remain unknown. Synthetic inputs are under `reference/iis/`.

Relevant upstream source mappings were reviewed against the pinned snapshot. The handoff fixtures are reduced synthetic projections; no genuine export has been used for end-to-end compatibility certification. The initial release supports no native collection or remediation.

See [CHANGELOG.md](CHANGELOG.md) for implementation progress and release notes.
