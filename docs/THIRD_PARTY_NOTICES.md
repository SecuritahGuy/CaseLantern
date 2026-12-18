# Proposed third-party notices

This draft identifies license evidence for distribution review, not a legal conclusion. Binary inventories and notices must be regenerated and reviewed against the exact release artifacts and toolchain. CaseLantern's own license remains undecided.

| Component | Version | Source | License evidence |
| --- | --- | --- | --- |
| jsonschema/v6 | v6.0.3 | `github.com/santhosh-tekuri/jsonschema/v6` | [Apache 2.0](third-party/jsonschema/LICENSE) |
| yaml/v4 | v4.0.0 | `go.yaml.in/yaml/v4` | [Apache 2.0](third-party/yaml/LICENSE); [MIT for identified libyaml-derived files](third-party/yaml/NOTICE) |
| x/text | v0.14.0 | `golang.org/x/text` | [BSD-style license](third-party/go/LICENSE), [patent grant](third-party/go/PATENTS) |
| Go runtime and standard library | go1.27.5 in the candidate procedure | `https://go.dev/dl/` | [Go license](third-party/go/GO-LICENSE), [patent grant](third-party/go/GO-PATENTS); inspect the exact distribution for additional notices |

The selected source module graph also lists regexp2, x/mod, x/sys and x/tools, which were not in the CLI package dependency closure at the reviewed revision. They remain documented in the [source SBOM](sbom/go-modules.spdx.json), and should not be assumed to be shipped solely because they occur in that graph. Check each binary-specific SBOM and build metadata for the final candidate. Go binary metadata may omit packages, file-level licenses and statically linked code; manual review is still required.
