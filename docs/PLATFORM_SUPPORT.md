# Platform support evidence

The release packager targets Windows, Linux, and macOS on amd64 and arm64. A successful cross-build is recorded as **built** only. Execution and provider testing are separate evidence levels; a cross-build alone does not establish a supported host.

| Target | Build | Executed here | Provider evidence |
|---|---|---|---|
| Windows amd64 | cgo-disabled cross-build | Windows PowerShell 5.1 / Go importer exercised in UTM; native collector Pester mocks passed | Live [approved UTM export](WINDOWS_LAB_VALIDATION.md) and mocked checks. Live IIS-installed and genuine upstream export coverage remain open. |
| Windows arm64 | cgo-disabled cross-build | Not run | None |
| Linux amd64 | cgo-disabled cross-build | Not run on Linux in this session | None |
| Linux arm64 | cgo-disabled cross-build | Not run | None |
| macOS amd64 | cgo-disabled cross-build | Not run on Intel macOS | None |
| macOS arm64 | cgo-disabled native build and CLI smoke | Yes, on Apple Silicon macOS | Import/replay CLI tests; no platform-specific evidence provider |

The Go tests run natively on Windows, Linux, and macOS in GitHub Actions. This records test execution on CI runner images, not support for every OS release or architecture. Minimum operating-system versions, clean-machine installation, signed releases, and provider qualification remain open. See the [roadmap](../ROADMAP.md) for release gates.
