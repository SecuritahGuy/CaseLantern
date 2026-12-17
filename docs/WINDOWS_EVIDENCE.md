# Importing saved Windows evidence

`caselantern import` accepts legacy IIS Sentinel assessment JSON (1.5 and preserved EVTX 1.0) and the versioned `windows-evidence/v1alpha1` interchange contract. The contract describes an already saved assessment. Import is offline and does not inspect the analyst workstation, open archives, launch PowerShell, or contact the evidence origin.

The legacy path decodes the source schema into the existing normalized findings, coverage, and claim model, then uses the same JSON and HTML writers. Schema 1.5 carries the full IIS assessment families; schema 1.0 carries preserved event findings and archive coverage. Neither legacy format consistently supplies a provider ID/version, an explicit unknown collection time, a distinct source analysis time, a stable archive identifier, or versioned per-capability outcomes tied to stable component IDs and source references. M4a adds those missing provenance fields for a saved export without changing the legacy source formats.

The local [JSON Schema](windows-evidence-v1alpha1.schema.json) is embedded in the binary and is also used by tests. Inputs pass the existing 32 MiB size limit, UTF-8, duplicate-key and nesting checks before strict schema and semantic validation. Unknown properties and unsupported versions are rejected. Errors use safe reason codes and do not echo input values. The original file is read without modification and its full byte digest appears as `input_sha256`.

The schema keeps provider ID/version, origin kind, an optional safe origin label, an archive ID for preserved archives, collection and analysis time claims, per-capability outcomes and coverage units/counts, stable component IDs, capability-attributed findings, optional source scopes/channels, and JSON Pointer source references. A time claim must say `known` with a timestamp or `unknown` with no timestamp. Event time is separate on each finding. The import timestamp is not substituted for missing source analysis or collection time.

Capability outcomes are `complete`, `partial`, `access_denied`, `unavailable`, `disabled`, `blocked`, `unknown`, or `architecture_limited`. The last outcome is reserved for a reviewed capability that cannot run on the current Windows architecture; it remains distinct from a missing source or an application-control block. A complete result must account for all expected coverage units; failure outcomes require their matching safe reason code and cannot carry findings. For `records` coverage, retained unique source records cannot exceed `observed`. A complete check with zero findings remains `read_as_reported` and shows `findings: 0`. A failed check is visible as `unavailable` with its reason code. An ambiguous localized label is kept as `unknown`; it is not translated into a successful or failed result. These per-capability rows determine the overall `partial`, `read_as_reported`, or `unavailable` summary.

Only allowlisted contract fields enter the report. `private_notes` is accepted as private source context but never emitted. Arbitrary source objects and paths are not copied; display labels that look like filesystem paths or contain control characters are rejected. HTML labels are escaped. Event and record identifiers are optional unsigned decimal strings of 1–20 digits bounded by uint64; opaque identifiers are not supported in v1alpha1. Values remain strings and are never converted through floating point. Strong identity requires `source_scope_id`, `channel`, and `record_id`; preserved archives also include their archive ID. Event type, label, timestamp, component, or generated report ID alone is not identity. Without those fields, a finding is weak and the report lists `record_identity_incomplete`. Only an identical source pointer can reconcile weak rows; matching labels or times never do. Duplicate source pointers are collapsed.

Try the synthetic Windows-origin sample:

```sh
go build -trimpath -o caselantern ./cmd/caselantern
./caselantern import --input reference/evidence/windows-assessment-v1alpha1.json --out ./demo-windows-evidence
```

The sample identifies a preserved archive, not the analyst's Mac. Its collection time is explicitly unknown and its analysis time and event time remain separate. The report shows a completed configuration review with zero findings alongside access denied, unavailable audit channel, disabled feature, blocked check, and ambiguous localized status. It supports the conclusion that those outcomes were reported by the named provider for this saved export. It does not establish the current host state, complete retention, or that an unavailable source had no events. Applicability, remediation, restart, and verification remain unknown.

The normalized finding shows its `capability_id` in JSON and HTML. Per-capability `findings` counts unique records associated with that check; one source record can be attributed to multiple checks, so the sum of capability counts can exceed top-level `unique_records`. The sample identifies its finding with the `iis-events` check.

## PowerShell 5.1 read-only collector

`tools/windows/Export-CaseLanternEvidence.ps1` is separately invoked and produces this same interchange contract. It requires `-ApprovedDisposableLab` and a new absolute drive-letter path. That switch records an operator attestation; it does not establish that the target is disposable. The script never modifies configuration and has no network, installation, remediation, or arbitrary command path. It writes UTF-8 JSON without a BOM and uses `CreateNew` so an existing destination is preserved. If writing fails after creating its file, it removes only that file. Diagnostics contain fixed reason codes rather than exception text or the destination path.

Current mappings:

| Capability ID | Read-only operation | Meaning of complete | Component |
| --- | --- | --- | --- |
| `windows.iis.service_state` | `Get-Service W3SVC` | Service status was observed (`Running`, `Stopped`, or another known service state) | `iis-w3svc` |
| `windows.audit.security.channel_availability` | `Get-WinEvent -ListLog Security` | The Security channel was enabled and accessible at collection time | None |
| `windows.audit.system.channel_availability` | `Get-WinEvent -ListLog System` | The System channel was enabled and accessible at collection time | None |

No event history is read. A successful channel check does not say that any events were reviewed. Missing channels, access denial, disabled channels, blocked checks, and ambiguous structured status remain distinct. The current operations do not depend on process or application-pool architecture; future architecture-specific capabilities can report `architecture_limited` separately. The script includes no host name, account, filesystem path, raw event message, secret, or exception text in the export.

The suite requires Pester 5 and runs under Windows PowerShell 5.1 in CI. It uses mocks for every provider call and requires `CASE_LANTERN_BIN` to point to a built CLI. Tests cover successful output, denied access, missing channels, disabled channels, blocked calls, ambiguous status, partial results, mixed outcomes, UTF-8 Unicode, empty and singleton arrays, and no-overwrite behavior. Each generated synthetic export is imported by that CLI and its JSON/HTML report is checked. Go contract tests separately cover the architecture-limited outcome.

An [approved disposable UTM lab run](WINDOWS_LAB_VALIDATION.md) produced equivalent Windows, macOS, and Linux reports. Genuine upstream export compatibility, a live W3SVC observation, and x86/x64 application-pool comparison remain open. Do not infer broader Windows client/server support from these host-independent checks.


An ordinary IIS service state is recorded as a configuration observation. It remains visible even when the investigation status is `undetermined`. A completed channel check means CaseLantern could read the log settings. It did not inspect events or measure event retention. The `go build` example requires a source checkout. An extracted archive already contains the binary and the synthetic input.
