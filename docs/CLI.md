# CLI reference

Run `caselantern help` for command syntax. `import` reads a supported saved JSON document and creates `report.json` and `report.html` in a new output directory. `validate` checks an advisory pack and `replay` evaluates a saved log within an explicit inclusive RFC3339 window. The [pack guide](ADVISORY_PACKS.md) describes supported formats and examples.

Exit code 0 means the requested output was produced, including reports with partial coverage or findings. Exit 2 indicates invalid input or usage. Exit 3 indicates an I/O error or output conflict. Content verification rejects invalid content with exit 2.

Imported JSON is limited to 32 MiB, 64 nested containers, and 100,000 source finding entries. Advisory packs are limited to 1 MiB and 128 checks, with bounded YAML depth and node counts. Replay streams logs up to 4 GiB with a 1 MiB physical-line limit. The default retained-match cap is 10,000; `--max-records` changes it without stopping the scan. Tomcat input has additional per-field and row limits in its [guide](TOMCAT_RESPONSE_INTEGRITY.md).

Select regular input files on a trusted local filesystem and a trusted output parent. Direct input symbolic links are refused. Go cannot uniformly identify network mounts and platform-specific reparse behavior, so avoid network paths and reparse points. Output creation is exclusive. Reports use private permissions where supported and omit raw paths, request fields, user agents and credentials. Handle remaining indicators and source pointers under case policy.

## Case replay

A case scope pins the original advisory-map bytes, an inclusive time window, and the requested mappings. Run the synthetic example from the repository or extracted archive root:

```sh
./caselantern case replay \
  --scope reference/case/scope.json \
  --advisory packs/advisory-training/web-1.0.0.yaml \
  --pack iis-access=packs/iis-training/pack.yaml \
  --input iis-access=reference/replay/iis.log \
  --pack nginx-access=packs/nginx-training/pack-v0.1.0.yaml \
  --input nginx-access=reference/replay/nginx.jsonl \
  --analysis-time 2026-12-17T00:00:00Z --out ./case-web-01
```

Open `case-web-01/case.html` to review the index and separate reports. Each requested mapping can have one pack and one input; omit both to leave a visible evidence gap. At least one complete pack/input pair is required. Mappings outside the scope are listed separately. Scope asset aliases are operator claims, and a null alias means unknown. Shared input bytes do not establish corroboration. Digests identify bytes but do not authenticate their origin. No incident conclusion or event correlation is computed across sources.

The [scope schema](case-scope-v1alpha1.schema.json) and [summary schema](case-summary-v1alpha1.schema.json) are separately versioned. Scopes are limited to 64 KiB and 32 targets; each child retains at most 10,000 matching records by default and `--max-records` accepts 0–10,000. Totals and input digests cover the full scan.

Case replay rejects malformed flags and incomplete pair counts first, then validates scope and advisory, scope targets and assignment keys. It checks supplied packs and bindings in advisory-map order before opening any evidence. Evidence is then processed in the same order; output and input I/O failures retain their distinct diagnostic codes. This order is independent of assignment argument order.

A digest identifies the supplied bytes; it does not authenticate who supplied them. Equal input digests identify repeated bytes, not independent corroboration. Different digests do not prove independent collection.

## Local Node.js version review

Use `scan node --pack FILE --node ABSOLUTE-EXECUTABLE --out NEW-DIRECTORY` to run a selected trusted local Node.js executable with `--version` and compare the result to a version advisory. See the [Node version scan guide](NODE_VERSION_SCAN.md) for security boundaries and an example. No patching or remote scan is performed.
