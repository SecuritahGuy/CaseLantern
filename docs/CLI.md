# CLI reference

Run `caselantern help` for command syntax. `import` reads a supported saved JSON document and creates `report.json` and `report.html` in a new output directory. `validate` checks an advisory pack and `replay` evaluates a saved log within an explicit inclusive RFC3339 window. The [pack guide](ADVISORY_PACKS.md) describes supported formats and examples.

Exit code 0 means the requested output was produced, including reports with partial coverage or findings. Exit 2 indicates invalid input or usage. Exit 3 indicates an I/O error or output conflict. Content verification rejects invalid content with exit 2.

Imported JSON is limited to 32 MiB, 64 nested containers, and 100,000 source finding entries. Advisory packs are limited to 1 MiB and 128 checks, with bounded YAML depth and node counts. Replay streams logs up to 4 GiB with a 1 MiB physical-line limit. The default retained-match cap is 10,000; `--max-records` changes it without stopping the scan. Tomcat input has additional per-field and row limits in its [guide](TOMCAT_RESPONSE_INTEGRITY.md).

Select regular input files on a trusted local filesystem and a trusted output parent. Direct input symbolic links are refused. Go cannot uniformly identify network mounts and platform-specific reparse behavior, so avoid network paths and reparse points. Output creation is exclusive. Reports use private permissions where supported and omit raw paths, request fields, user agents and credentials. Handle remaining indicators and source pointers under case policy.
