# CaseLantern

CaseLantern is an offline incident-response tool being developed to evaluate many different advisories using versioned, data-driven definitions and reviewed evidence providers. The goal is to let analysts add advisory content in YAML and use a shared analysis and reporting system across products and evidence sources. Each new evidence format or capability still needs a reviewed provider mapping; a YAML definition cannot make an arbitrary vulnerability or evidence source supported on its own.

Today, CaseLantern imports IIS Sentinel assessments and Windows evidence, compares Tomcat response records, checks saved IIS and custom NGINX JSON Lines logs against advisory packs, and can review the version reported by an explicitly selected local Node.js binary. Reports show findings and gaps in the available evidence. The local Node version probe runs the selected executable; the CLI does not perform general-purpose remote vulnerability scanning.

Version 0.6.0 is in development and has not been released. Building from source requires Go 1.27 or later. The build may download Go dependencies; the resulting CLI runs offline. The example uses synthetic data and requires no Tomcat server.

From the repository root on macOS or Linux:

```sh
go build -trimpath -o caselantern ./cmd/caselantern
./caselantern import --input reference/tomcat/response-integrity.json --out ./tomcat-review
```

In Windows PowerShell:

```powershell
go build -trimpath -o caselantern.exe ./cmd/caselantern
.\caselantern.exe import --input reference/tomcat/response-integrity.json --out .\tomcat-review
```

Open `tomcat-review/report.html` or use `report.json` for automation. The example has 10 issued responses. Five could be compared with a received response; three matched and two differed. Coverage is `partial` and the investigation is `review_required`. The mismatches warrant review and do not establish a cause.

Each report requires a new output directory. Choose another output path when repeating a command.

## Other tasks

- [Import saved Windows evidence](docs/WINDOWS_EVIDENCE.md). The separate PowerShell 5.1 collector is restricted to an approved disposable lab.
- [Compare Tomcat response records](docs/TOMCAT_RESPONSE_INTEGRITY.md).
- [Review a local Node.js version](docs/NODE_VERSION_SCAN.md) against a version advisory.
- [Replay a scoped case with independent evidence reports](docs/CLI.md#case-replay).
- [Validate packs and replay logs](docs/ADVISORY_PACKS.md). NGINX replay requires the documented custom JSON Lines format.
- [Prepare a plan and review external claims](docs/CHANGE_MANAGEMENT.md). Provider claims remain unauthenticated; there is no apply command.
- [Verify a signed content bundle](docs/CONTENT_DISTRIBUTION.md) using an operator-controlled trust policy.
- [Review release readiness and dependencies](docs/RELEASE_READINESS.md), and [qualify a candidate archive](docs/PLATFORM_QUALIFICATION.md).
- [Build local archives](docs/PLATFORM_SUPPORT.md). An extracted archive contains its executable and examples and needs no Go toolchain for ordinary use.

See the [CLI reference](docs/CLI.md), [report contract](docs/JSON_CONTRACT.md), [architecture](docs/ARCHITECTURE.md), [security guidance](SECURITY.md), and [roadmap](ROADMAP.md).
