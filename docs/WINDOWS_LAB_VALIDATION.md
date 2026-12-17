# Windows lab validation, 2026-12-17

Validated commit `f2b3833` (development version `0.6.0`) on the operator-approved IIS Sentinel Windows Lab in UTM. The guest reported Windows build `10.0.26300.0` and PowerShell `5.1.26100.10248`. The guest agent ran PowerShell as LocalSystem in an AMD64 process. This run does not establish results for a standard user, Windows Server, or an IIS host with W3SVC installed.

The reviewed collector ran once with `-ApprovedDisposableLab` and a new destination under the guest's temporary directory. No services, audit configuration, or OS settings were changed. The collector read service and audit channel settings. It did not inspect event records. Separate direct checks confirmed that the W3SVC query returned no service and both log channels reported enabled.

| Collector capability | Outcome | Observed / expected |
| --- | --- | --- |
| IIS service state | `unavailable` (`source_unavailable`) | 0 / 1 |
| Security audit channel availability | `complete` | 1 / 1 |
| System audit channel availability | `complete` | 1 / 1 |

The Windows AMD64 executable and the native macOS ARM64 executable imported the same saved JSON bytes. Windows and macOS produced byte-identical JSON and HTML reports. Both reported `coverage=partial`, `incident=undetermined`, zero unique records, known collection and analysis times, and unknown historical retention. The input SHA-256 reported by Windows and both importers was `b1def16e6d5f694c0d1d3002a14da30f9420aa5ec38cbfaff78bb9b447a65b0d`.

The repository contains this sanitized result summary only. Linux equivalence, a live IIS-installed result, standard-user behavior, and genuinely collected upstream IIS Sentinel imports remain open. The existing mocked Pester suite covers service state and unavailable paths.
