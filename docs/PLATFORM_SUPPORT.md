# Platform support evidence

The following table records the [CI run for commit 1d39ca6](https://github.com/SecuritahGuy/CaseLantern/actions/runs/50129749084) on 2026-12-17 and the saved-export comparison using analyzer revision `f2b3833`. Cross-building alone does not establish platform support.

| Platform | Build target | CI execution | Saved-export import | Live collection |
| --- | --- | --- | --- | --- |
| Windows amd64 | Built | Go tests, vet, CLI smoke, and 9 mocked Pester tests passed | Imported at `f2b3833` | PowerShell 5.1, LocalSystem, AMD64 process; W3SVC absent |
| Linux amd64 | Built | Go tests, vet, CLI smoke, and race job passed | No approved lab comparison recorded | None |
| macOS arm64 | Built | Go tests, vet, and CLI smoke passed | Imported at `f2b3833` | None |
| Linux arm64 | Built | No matrix job | Imported in UTM at `f2b3833` | None |
| Windows arm64 | Cross-built | No matrix job | None | None |
| macOS amd64 | Cross-built | No matrix job | None | None |

The [lab record](WINDOWS_LAB_VALIDATION.md) gives the shared input, JSON, and HTML digests and the collection scope. Minimum OS versions, clean-system installation, live IIS-installed collection, standard-user behavior, genuine upstream exports, signing, and notarization remain open.

To build unsigned local archives from a clean source tree, run `go run ./tools/release --out NEW-DIRECTORY`. The output includes one ZIP per target, a checksum list, example packs, and build provenance. Extract the appropriate archive and run its included `caselantern` executable; Go and network access are not required for normal analysis.

## Recent case replay validation

At commit `bd13a1c`, [CI run 50309593222](https://github.com/SecuritahGuy/CaseLantern/actions/runs/50309593222) passed the Go suite on Linux, macOS and Windows, the Linux race suite, and nine mocked Windows Pester tests. These mocks are not live collection. The documented case example ran from an extracted unsigned macOS ARM64 archive, with two requested sources evaluated. Six archives were cross-built and their checksums verified; this alone does not establish native execution or clean-system qualification on the other targets. The historical lab observations above remain unchanged.

On 2026-12-18, two local archive builds from commit `40e1fc8` on macOS ARM64 with Go 1.27.5 produced byte-identical ZIPs for all six targets, and all archive checksums passed. The packaged case example ran on that macOS host and as an unprivileged user in a UTM Linux ARM64 guest. Both evaluated two requested mappings and produced identical `case.json` (SHA-256 `979049ea1ef6ece7792aa87927ba3b619e2ae120a26de41e9c5bb531adba82e7`) and identical child JSON reports. This is same-host repeatability plus two native executions, not an independent rebuild or clean-system qualification. The Windows archive was cross-built; no Windows archive execution was performed in this check.

## Candidate qualification

Use the [archive qualification procedure](PLATFORM_QUALIFICATION.md) for an exact candidate and preserve the emitted hashes, OS version and operator attestations. Historical CI and lab observations above do not establish clean, disconnected qualification of a later candidate. Cross-built targets require separate native testing before they can be claimed as qualified.

The candidate procedure was exercised at commit `abcc86c1e025ec869289b2fb089b29f5389f30a27351f142bb2893e1ed8c45ed`. On macOS 26.6.2 ARM64, UID 501, the unsigned archive SHA-256 was `5986885ee93ac9e75b4f019a92d04316d51bf2eb986c43cb4219d5ef38df14dd` and executable SHA-256 was `099ad2c97d086ff1913e3602115dc41e30bd664b1d2cb838a7dc74441c637df6`. On Kali Linux 7.1.5 ARM64, UID 1000, an independently built archive SHA-256 was `5409a2258ebfea0fd0afcc1d65a54bab302499c605097104100a00c07d82dc00` and executable SHA-256 was `87b4cafab5072e02e006b1741b4707e8117f056a0ed75dc9cc88e0f31f6aa4ec`. Both passed all nine qualification script checks. Neither disconnected networking nor absence of a Go installation was attested, so these are native execution checks, not clean-system qualification.

For that revision, separate macOS and Linux ARM64 builds produced identical executable hashes for all six targets. Their archive hashes differed; comparison of each ZIP member showed that only `BUILD.json` differed, recording the builder platform in the Go version. The Linux toolchain archive was verified against its published SHA-256; the macOS build used the locally installed Homebrew toolchain. This cross-host comparison does not establish independent reproduction using identical verified toolchain distributions.

### Isolated offline candidate checks

On 2026-12-18, the unsigned candidate from [run 50377005380](https://github.com/SecuritahGuy/CaseLantern/actions/runs/50377005380), source `db5ef8b7a89e6e078b5fc91b6d100dea22cae7d5af42f2884914ffabf77c1d97`, passed all nine checks in the current qualification script on two ARM64 systems. The script compared the archive, executable and used fixtures to the candidate record before running. The record is unsigned and does not authenticate origin.

| Execution environment | Archive SHA-256 | Executable SHA-256 | Conditions and limits |
| --- | --- | --- | --- |
| Kali 2026.3, Linux kernel 7.1.5, ARM64 | `e77f70c9113c3410b0bf48afcd910430d79f67413da31eb527d2576935361ee3` | `87b4cafab5072e02e006b1741b4707e8117f056a0ed75dc9cc88e0f31f6aa4ec` | UID/EUID 1000, no effective capabilities, a disposable bubblewrap filesystem view with only host Python and library mounts, and a separate network namespace exposing loopback only. An external connection returned `ENETUNREACH`; no Go executable was present in the available runtime. The underlying UTM guest was an existing installation, not a freshly installed clean system. |
| macOS 26.6.2, ARM64 | `a53f110116ea7aac02231bd5623a0487628ad3219f60e8ad5f507359a8c88491` | `099ad2c97d086ff1913e3602115dc41e30bd664b1d2cb838a7dc74441c637df6` | UID/EUID 501; `sandbox-exec` denied process networking and an external connection returned `EPERM`. The existing host had Go installed and was not a clean system. The host network itself was not disconnected. |

These results establish bounded, unprivileged offline execution in the described process environments, not full clean-system qualification or a Windows result. Qualification JSON, environment observations, sandbox configuration, candidate records, and the two checked archives are saved under `~/Documents/CaseLantern-Release-Evidence/qualification-db5ef8b-*`; each directory has a checksum list. These are local records and require normal backup. A later documentation commit does not change the identity of the tested candidate.

A Windows x64 qualification attempt on 2026-12-18 reached Windows Server setup in an x86-64 guest emulated on an ARM64 host. The guest did not have a bootable installed Windows environment available, so no candidate executable or qualification checks were run there. Windows x64 offline, unprivileged and no-toolchain qualification remains open; an emulated guest result must also be distinguished from execution on native x64 hardware.
