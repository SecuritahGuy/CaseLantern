# CaseLantern engineering roadmap

**Working name** · CaseLantern &nbsp; **CLI** · caselantern &nbsp; **Decision** · Go core, Windows PowerShell 5.1 providers, optional Python authoring tools

An analyst should be able to review a saved assessment, identify missing evidence, examine preserved logs against a specific definition and hand off a justified change. A later review should show exactly what changed, what was verified and which investigative questions remain open.

Use CODEX_PROMPT.md for the initial implementation. Each later milestone below has a separate assignment. Implement one milestone at a time and retain a working CLI after each merge.

## Product decisions

| Concern | Decision | Reason |
|---|---|---|
| Deployment | Prebuilt native Go executable for each supported operating system and CPU. Keep the ordinary core build free of cgo. | Analysts need no Go toolchain or package downloads to review evidence. |
| Portability | Separate analysis workstation, evidence origin and intended change target. | A Mac reviewing Windows logs must never become the remediation target. |
| Definitions | YAML supplies typed data and references registered capabilities. Existing catalogs can stay JSON. | A content author can update indicators and guidance without shipping executable code. |
| Windows | Retain reviewed Windows PowerShell 5.1 logic for Desktop .NET, IIS and Windows servicing. | The existing effective configuration checks use System.Web and Windows PowerShell. |
| Python | Optional for conversion, fixtures and analyst utilities. | No second implementation of matching, reporting or case decisions. |
| Operation | Start offline, one case at a time, no required daemon, database or account. | Easy evaluation in an isolated environment. |
| Authority | Inspection, proposal, approval, execution and verification remain separate. | A match can justify investigation. It cannot authorize a change. |

**Deferred scope** includes enterprise scheduling, a web dashboard, fleet enrollment, remote execution and a public plugin marketplace. Revisit only with demonstrated demand.

## Release sequence

| Milestone | Deliverable | Indicative effort for one engineer |
|---|---|---|
| M1 · 0.1 | Existing IIS JSON to portable reports | 3–5 days |
| M2 · 0.2 | Strict YAML definitions and offline W3C replay | 3–5 days |
| M3 · 0.3 | NGINX replay, content-only update and cross-platform comparison | 2–4 days |
| M4 · 0.4 | Native Windows evidence handoff and provider contract | 4–7 days |
| M5 · 0.5 | Reviewed plans, receipt imports and independent verification | 4–7 days |
| M6 · 0.6 | Broader evidence support and signed content distribution | 5–10 days |
| M7 · 1.0 | Hardened release and support matrix | 5–10 days |

Planning estimates assume familiarity with Go, prompt review, access to representative test systems and no procurement delays. They exclude privileged change execution. Treat day ten as a decision point even if the first three milestones take longer. Scopes and version numbers are suggestions.

## M1 · Make existing investigations easier to read

**First PR** · Import IIS Sentinel 1.5 full assessments and 1.0 preserved event hunt reports.

Build a thin CLI, one typed normalized result, source-specific import logic and two renderers. The JSON result is the machine contract. The HTML should answer the analyst’s first questions without making them inspect raw JSON. Show coverage, scope, matched evidence, missing sources, proposed review steps and the difference between baseline evidence and verified change.

- Preserve original pointers for reconciled records. For a line appearing in two source arrays show one record with two references.
- Treat archive identity as part of event identity. Keep record IDs lossless across Go and downstream JavaScript readers.
- Reject unknown schema versions. Surface source errors through safe reason codes.
- Keep the old repository untouched. Document the pinned upstream revision and limitations of the reduced fixtures.

**Merge gate** · Pass all seven supplied scenarios plus the negative tests in the prompt. Check one redacted full export and one genuine archive-hunt JSON export from a disposable Windows lab before claiming full upstream compatibility. A missing lab result should remain explicit. Cross-compilation alone does not qualify a platform for support.

## M2 · Validate a definition and replay preserved IIS logs

**Implementation status · Complete locally:** strict offline pack validation, the `validate` and `replay` commands, bounded IIS W3C streaming, typed exact matching, complete input hashing, coverage/provenance, and a replay report variant are implemented. The CLI acceptance fixture remains synthetic. Native test evidence is tracked separately from cross-builds in [platform support](docs/PLATFORM_SUPPORT.md).

**Codex assignment** · Extend the existing CLI with validate and replay. Keep import backward compatible. Support the W3C fixture and two exact typed checks. Create a versioned production schema and document conversion from the pilot.

Proposed commands for this milestone and later ones are design examples.

```sh
caselantern validate --pack packs/iis-training/pack.yaml
caselantern replay --pack packs/iis-training/pack.yaml --input reference/replay/iis.log --start 2026-12-16T00:00:00Z --end 2026-12-16T04:00:00Z --out case-iis
```

The first production definition could look like this. All observables are synthetic.

```yaml
api: advisory/v1alpha1
id: iis-training
version: "0.1.0"
owner: response-team
purpose: training
source: iis.w3c
checks:
  - id: training-peer
    field: client.ip
    equals: "192.0.2.44"
  - id: training-agent
    field: user_agent
    equals: "TrainingClient/1.0"
review: windows.iis.servicing
```

1. Select a maintained YAML library after reviewing its dependencies and release status. Decode through a bounded syntax tree, validate against a local schema, then check semantics and provider compatibility. Reject duplicate keys, unknown fields, implicit coercion of string identifiers, aliases, custom tags, merge keys, remote references, embedded commands and unbounded nesting. Limit pack bytes, check count and scalar lengths. Never retrieve a schema over the network.
2. Normalize input once and perform typed exact lookups. Parse W3C headers as they change within a file. Match the logged user agent exactly. Canonicalize IPs with net/netip including IPv4-mapped IPv6. Treat absent values as missing observations. Preserve all match IDs per record.
3. Stream large logs with bounded row length and memory. Hash bytes as read. Use inclusive explicit UTC bounds with offsets accepted. Preserve original line numbers. Count invalid, out-of-window and usable records, plus per-check coverage. Distinguish a capped display from an incomplete read. Continue counting after a display cap.
4. Reuse the M1 report model. Identify direct replay separately from imported summaries. Include the exact evaluated definition digest, source file digest and analysis window. No host applicability conclusion may be produced from a web log alone.

**Merge gate** · Six in-window records, one outside, two matched records at lines 5 and 9, three individual check hits, IP coverage 6/6 and user-agent coverage 3/6. Verify the CLI rejects a malformed definition before reading the log. Add fuzz tests for header changes, invalid timestamps, malformed rows and oversized input.

## M3 · Prove reuse on a second workload

**Implementation status · Mechanically complete; adoption decision open:** custom NGINX JSON Lines replay uses the shared matcher and report path. Versioned NGINX definitions replay the same fixture with content-only indicator changes and no CLI rebuild. Native Windows, Linux, and macOS CI tests passed for commit 5410eb4; see the platform support evidence matrix for the scope of those tests. The time-saving target remains unmeasured without a fair earlier-toolkit baseline, so the adoption decision is open until comparable evidence is available. See [M3 review](docs/M3_REVIEW.md). A [Tomcat advisory evaluation](docs/TOMCAT_ADVISORY_EVALUATION.md) exercised the shared change workflow with synthetic, manually supplied claims. A first [offline Tomcat importer](docs/TOMCAT_RESPONSE_INTEGRITY.md) handles saved response integrity records. Runtime inventory, route coverage, and the time-saving target remain open.

**Codex assignment** · Add a reader for the supplied NGINX JSON Lines layout. Keep one shared matcher and renderer. Add a third training case by changing only a definition, documentation and expected data.

Map time_iso8601, remote_addr and http_user_agent into the same evidence model. Document that this is a custom NGINX format. Do not imply coverage of the default combined format.

| Test | Expected result |
|---|---|
| Original NGINX fixture | Two in-window rows, one matching record with two checks. UTC time matches IIS line 5. |
| Change peer to 203.0.113.9 and bump definition version | Two matching records with one check each. Input digest stays fixed and definition digest changes. |
| Identical fixtures on Windows, Linux and macOS | Equivalent normalized findings, times, counts and decisions after excluding documented run metadata. |
| Display cap of one record on the IIS fixture | Report one retained record, two total matches and an explicit omission count. Coverage scanning continues. |

**Day-ten review.** Record engineering time for the content-only case and for a comparable extension to the original toolkit, excluding advisory research. Run the same preserved evidence through an existing tool such as Velociraptor plus a converter where available. Measure setup time, disconnected operation, fidelity, privacy and maintenance. Record missing comparisons as unknown. Measure wall time and peak memory on a reproducible synthetic log at two sizes. Report the machine, file size and row count with the results.

**Continue when** the content-only case needs no Go changes, preserves all evidence and cuts comparable implementation and test time by roughly half. The synthetic indicator substitution proves mechanics only. Repeat with a genuinely different reviewed advisory before projecting annual savings. If the test fails, keep the renderer, correct the provider boundary or adopt the cheaper existing integration.

## M4 · Connect Windows safely

**M4a implementation status · Complete locally:** `import` also accepts the offline `windows-evidence/v1alpha1` saved-assessment contract. The contract records provider and origin provenance, explicit collection and analysis time claims, per-capability outcomes and coverage, stable components, and source references. JSON and HTML reports show unavailable checks beside completed checks. This does not implement collection. The [approved UTM lab validation](docs/WINDOWS_LAB_VALIDATION.md) yielded byte-identical Windows and macOS reports from the PowerShell 5.1 collector. The lab did not return W3SVC. Genuine upstream exports and a live IIS-installed comparison remain open.

**Codex assignment** · Define a narrow, versioned evidence interchange contract and build a separately invocable Windows PowerShell 5.1 collector for a disposable lab. Start by importing the existing assessment output. Reuse working native code where licensing permits, with upstream notices and attribution.

- Separate read-only collection from installation. No execution of commands or paths supplied by a pack. Keep manual export and import usable where a new executable is disallowed on the server.
- Define provider version, capability, evidence origin, timestamps, status, errors, coverage and stable component IDs. Preserve original labels for display. Map ambiguous legacy labels to unknown.
- Validate Windows client and server behavior, x86/x64 application pool differences where relevant, missing audit channels, localized output, denied access, disabled features and application control restrictions.
- Never bypass endpoint controls. An unsupported check produces a visible gap. Capture results alongside existing Pester tests and compare with upstream using the same sanitized observations.

**Merge gate** · One approved lab export renders equivalently on all three analyst operating systems. Every unavailable collection capability is visible. No test triggers Windows Update, a reboot or configuration changes.

## M5 · Assist with remediation and verify results

**Implementation status · Complete locally:** strict local change-plan creation, external receipt import, and fresh target observation verification are available through `plan`, `receipt`, and `verify`. There is no apply command. Synthetic acceptance tests cover target mismatch, stale and changed revisions, pending restart, later boot without active evidence, open findings after component verification, partial multi-item outcomes, and idempotent receipt re-import.

**Codex assignment** · Implement a local plan exporter and receipt and verification importers. Model a service-owner handoff. Do not add an apply command.

- A proposal records case, asset, component, advisory, fact timestamps, policy and content digests, intended outcome, blockers, responsible team, recovery route and acceptance checks. Missing identity or stale applicability prevents an actionable proposal.
- A receipt records target identity, external job, relevant package or change identity, revision, time, per-item outcome, remaining restart requirements and provenance. Imported receipts are claims until authenticated and reconciled.
- A verification run uses fresh target evidence. Track requested, completed, pending restart, failed, partial, changed since planning and verified outcomes separately. Replaying a receipt must be idempotent.
- Keep response guidance independent of asset posture. A confirmed update can coexist with open historical leads. A lack of findings cannot close the investigation.

**Merge gate** · Demonstrate the matrix below using synthetic cases.

| Scenario | Required result |
|---|---|
| Successful receipt for another host | Reject linkage and retain unknown verification |
| Different package revision or expired plan | Require a new review |
| Successful installation with pending restart | Pending verification |
| Later boot without active component evidence | Restart observed, protection unverified |
| Active version verified with previous leads | Component verified, investigation still open |
| One failed item in a multi-item receipt | Preserve partial outcome and individual failures |
| Same receipt imported twice | No additional completed change |

## M6 · Add coverage and trustworthy releases

**Implementation status · In progress locally:** offline Ed25519 ZIP-bundle verification uses an external operator trust policy, digest and membership checks, expiration, a revocation-freshness deadline, and per-content downgrade floors. Golden synthetic tests cover valid signatures, tampering, path escape, expiry, stale revocation policy, revoked signers, and downgrade rejection. No provider source has been selected because no specific user demand is recorded; source selection remains open. Content verification does not extract or authorize packs, and the release trust lifecycle remains an open review item.

**Codex assignment** · Prioritize the next source from real user demand. Add one provider at a time with a documented field map, bounded parsing, privacy review and golden tests. Implement authenticated content distribution before accepting public packs.

Suggested order is preserved HTTPERR, reviewed process-event exports, Linux journal exports and macOS exported events. Evaluate external Sigma or YARA backends only if they preserve field coverage and provenance. Test each supported rule mapping. Unsupported rules must be listed explicitly. Review third-party rule licenses separately.

For distributed packs, verify a signed manifest covering all files, versions, owners, upstream source references, review dates, expiration, compatibility and digests. Pin trusted signing identities outside the bundle. Refuse tampering, path escape, downgrades and missing dependencies. Explicit, labeled archival replay may use trusted outdated content with change proposals disabled. A content signature never authorizes a system change.

**Merge gate** · Test valid, altered, stale, downgraded, revoked and wrong-signer bundles on a disconnected machine with a pre-provisioned trust policy. Define what happens when revocation freshness cannot be established.

## M7 · Release a supportable utility

**Implementation status · Preparation only:** local packaging now produces deterministic unsigned archives for all six OS/architecture targets and a checksum list. The platform matrix separates cross-build evidence, CI execution, local native execution, and provider testing. Minimum supported OS versions, clean-system install verification, signing, notarization, SBOM/provenance review, and publication remain incomplete; this is not a 1.0 release.

**Codex assignment** · Package only tested capabilities. Produce one archive per supported OS and architecture, example packs, hashes, signatures, dependency inventory, provenance, migration notes, security reporting instructions and a support table.

Target Windows, Linux and macOS on amd64 and arm64. Record each combination as built, executed, provider-tested or unsupported. Establish minimum supported OS versions on clean systems. Verify that no Go toolchain, Python installation, package manager or outbound connection is required for ordinary offline use. Document optional Windows capabilities and signing requirements independently.

Keep pull request jobs unprivileged. Separate release signing from untrusted build jobs. Use immutable action revisions, restricted permissions, dependency checks, parser fuzzing, race tests on a supported cgo-enabled runner and ordinary builds with cgo disabled. Review Windows signing and macOS signing and notarization before public distribution. Protect the release keys and document revocation and recovery.

**Release gate** · Verify installation and offline execution from the actual archives, malformed content handling, upgrade compatibility, report privacy and reproducibility. Document unsupported capabilities and unresolved gaps. Publish only with the owner’s authorization.

## Separate decision after the pilot

Privileged execution remains a separate product decision. Prefer the operator’s approved servicing system. If local execution is justified, commission a distinct reviewed executor with a protected identity, fixed action registry, target-bound time-limited approval, fresh precondition checks, a recovery route, durable partial-failure receipts and independent verification. Never allow arbitrary YAML commands or automatic changes triggered by a single IOC.

## Primary engineering references

- [IIS Sentinel source snapshot](https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748/tree/e6fad2aa809e9033d620a0d7f9cb2b640952e28e1e84b87ffcc3b115f103bc88) and [existing Windows validation](https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748/actions/runs/49829024735)
- [Go runtime and linking](https://go.dev/doc/faq), [race detector](https://go.dev/doc/articles/race_detector) and [filesystem boundaries](https://go.dev/src/os/root.go)
- [Windows PowerShell 5.1](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_windows_powershell_5.1) and [PowerShell language modes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes)
- [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use), [Sigstore verification](https://docs.sigstore.dev/cosign/verifying/verify/) and [TUF update metadata](https://theupdateframework.io/docs/overview/)
- [Velociraptor offline collectors](https://docs.velociraptor.app/docs/deployment/offline_collections/) and [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
