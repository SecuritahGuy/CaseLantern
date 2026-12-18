# Release readiness

Version 0.6.0 is in development. The [SPDX 2.3 module inventory](sbom/go-modules.spdx.json) records the selected Go module graph, including modules selected only through graph edges. It is a source dependency inventory, not a platform-specific binary SBOM. It excludes the Go compiler and standard library; archive production must capture the exact toolchain and produce a binary-specific inventory. License labels reflect upstream LICENSE and NOTICE files, not legal conclusions.

| Module | Version | Upstream license evidence | Role |
| --- | --- | --- | --- |
| github.com/santhosh-tekuri/jsonschema/v6 | v6.0.3 | Apache-2.0 | Direct |
| go.yaml.in/yaml/v4 | v4.0.0 | Apache-2.0 and MIT for identified libyaml-derived files | Direct |
| golang.org/x/text | v0.14.0 | BSD-3-Clause | Indirect, used by CLI |
| github.com/dlclark/regexp2 | v1.11.0 | MIT | Selected graph; not in current CLI dependency closure |
| golang.org/x/mod | v0.8.0 | BSD-3-Clause | Selected graph; not in current CLI dependency closure |
| golang.org/x/sys | v0.5.0 | BSD-3-Clause | Selected graph; not in current CLI dependency closure |
| golang.org/x/tools | v0.6.0 | BSD-3-Clause | Selected graph; not in current CLI dependency closure |

The locally tested compiler is Go 1.27.5; the Go distribution and standard library carry BSD-3-Clause licensing and include additional notices that require distribution review. The project has no selected license. The owner must decide licensing, and distribution must satisfy applicable dependency notice and license obligations. The existing archives are unsigned and do not establish origin; their checksums detect changes only when obtained through a trusted channel. Release signing, key custody and recovery, Windows code signing, macOS signing and notarization require decisions and validation before public distribution.

The packager snapshots a clean committed tree, records its commit and toolchain, uses fixed archive metadata, and builds with `-trimpath` and an empty build ID. Its deterministic packaging test compares identical inputs. Two full local builds at commit `40e1fc8` with Go 1.27.5 produced identical ZIP bytes for every target. Reproducibility across independent build systems, toolchain distributions and build environments remains unproven; build metadata itself records the toolchain version. Source commit IDs are provenance claims, not signatures. A release process should independently verify source, dependencies, compiler, artifacts and provenance.

The previous CI annotation named setup-go v6.1.0, whose pinned action declared Node 20. The workflow now pins v6.3.0, which declares Node 24. GitHub Actions must validate the changed action on each platform; bundled actions and future runner changes still require monitoring.

## Mandatory public-distribution gates

The following gates require recorded owner approval before publication; the unsigned candidate workflow does not grant it:

- [ ] Product owner selects the CaseLantern license and approves the distribution terms.
- [ ] Legal or designated reviewer approves [third-party notices](THIRD_PARTY_NOTICES.md), including Go runtime attribution and all final binary SBOMs.
- [ ] Security owner approves artifact signing, provenance verification, key custody, rotation, revocation and recovery in the [signing decision](RELEASE_SIGNING.md).
- [ ] Release owner approves Windows signing and macOS signing/notarization plans and their verification procedures.
- [ ] Release owner verifies source and artifact identities, pinned toolchain and dependencies, independent builds, and platform-specific SBOMs for the exact candidate.
- [ ] Platform owner completes [clean-system qualification](PLATFORM_QUALIFICATION.md), including disconnected, unprivileged and no-toolchain execution on each claimed platform.
- [ ] Product and security owners review open live-system and genuine upstream-evidence limitations, and explicitly authorize public distribution.

The manually triggered candidate workflow builds unsigned artifacts from an explicit SHA-256 Git commit on two isolated GitHub-hosted workers. It pins and checksums the Go and Syft downloads, verifies Go modules, validates SPDX schema offline and compares six archive and binary hashes. It uploads short-lived workflow artifacts only. `candidate-build.json` is an unsigned build record, not an authenticated attestation. Workflow artifacts, source, toolchain and dependency provenance still require independent review. Dispatch availability depends on GitHub workflow discovery and repository policy; no merge is required by this procedure.

A signing plan is an approval to design a process, not evidence that artifacts have been signed or signatures verified. Release gates require both the approval and successful independent verification of the final signed artifacts. Unsigned reproducibility does not demonstrate reproducibility after signing or notarization. The candidate build record is unauthenticated provenance; an authenticated attestation requires a separately trusted identity and verification policy. Candidate exercises, including operator attestations, do not replace clean-system qualification.

The isolated Linux and macOS ARM64 checks recorded in [platform support](PLATFORM_SUPPORT.md#isolated-offline-candidate-checks) exercised a pinned unsigned candidate with process networking denied. The Linux runtime view contained no Go executable. Neither test used a freshly installed clean system, and macOS retained an installed Go toolchain. The clean-system gate therefore remains open.

The local Node version scan added after the earlier candidate changes the executable and its subprocess security boundary. Prior candidate artifacts, SBOMs, reproducibility results and platform qualification do not cover it; produce and review a new candidate and repeat applicable gates before release.
