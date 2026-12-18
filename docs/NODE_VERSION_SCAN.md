# Local Node.js version review

CaseLantern can run an explicitly selected local Node.js executable with the fixed `--version` argument and compare the reported version against a reviewed YAML definition. It does not look for all installations, inspect running processes or containers, establish exploitation, execute YAML commands, install updates, or restart services. The selected executable runs with the caller's privileges; choose a trusted binary and a non-elevated account. Direct symbolic links are rejected, and the command requires an absolute executable path. Environment variables beginning with `NODE_` are removed from the probe to avoid Node startup hooks.

The [CVE-2026-143945 pack](../packs/node-cve-2026-143945/pack.yaml) represents the Node.js project's [December 2026 advisory](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability). It lists the affected Node.js 26 line up to 26.15.0 and the 27 alpha line through 27.0.0-alpha.0.3.0; upstream identifies 26.15.1 and 27.0.0-alpha.0.4.0 as fixed. The published ranges are version-based leads, not a substitute for vendor-specific backport review. The YAML contains only data and is never used to construct a shell command.

```sh
caselantern validate --pack packs/node-cve-2026-143945/pack.yaml
caselantern scan node --pack packs/node-cve-2026-143945/pack.yaml \
  --node /absolute/path/to/node --out ./node-review
```

On Windows supply an absolute path to `node.exe`. Open `node-review/report.html` or inspect `report.json`. `within_affected_range` means the selected binary reported a version in a listed range. `outside_listed_ranges` does not establish that a binary, application or host is safe. Failures to execute the binary or parse its version return an error and do not produce an assessment. The report records digests of the original pack, version output and binary bytes measured before execution; these do not authenticate their source and do not eliminate a file-replacement race. It omits the executable path and raw stderr. The selected binary can itself execute arbitrary code, including network or filesystem operations, with the caller’s permissions; do not run an untrusted executable to perform this check.

Version definitions use the separately versioned [version-advisory/v1alpha1 schema](version-advisory-v1alpha1.schema.json). Range bounds use semantic version precedence, inclusive `introduced` and exclusive `fixed`. Version checks and log indicator checks are independent. No indicator of compromise has been asserted by this pack; future reviewed indicators can be supplied separately through supported evidence sources. Read the upstream advisory for servicing guidance. Any future remediation execution requires a separate product and security decision, a concrete change plan, and appropriate operator authorization.
