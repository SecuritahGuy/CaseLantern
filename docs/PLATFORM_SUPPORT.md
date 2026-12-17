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

The [CI run for commit 5410eb4](https://github.com/SecuritahGuy/CaseLantern/actions/runs/50088138698) passed Go tests on Windows, Linux, and macOS, the Windows mocked collector step, and the Linux race job. The current review commits have been tested locally on macOS and have not run in Actions. This records execution on specific CI runner images, not support for every OS release or architecture. Minimum operating-system versions, clean-machine installation, signed releases, and provider qualification remain open. See the [roadmap](../ROADMAP.md) for release gates.
