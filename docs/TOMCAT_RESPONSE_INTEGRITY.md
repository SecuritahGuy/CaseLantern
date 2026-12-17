# Offline Tomcat response integrity evidence

CaseLantern can compare saved expected and observed response markers for the CVE-2026-136989 investigation. The importer accepts [a versioned JSON document](tomcat-response-integrity-v1alpha1.schema.json) containing independently prepared `issued` and `received` arrays. Use a separate document for each analysis scope. The importer consumes evidence already saved by the analyst. It makes no requests to a server.

```sh
caselantern import --input reference/tomcat/response-integrity.json --out ./tomcat-review
```

The example wraps the two synthetic JSONL files from the [advisory research kit](TOMCAT_ADVISORY_EVALUATION.md) in a single JSON object. To prepare another document, preserve the order of each array and set `schema` to `tomcat-response-integrity/v1alpha1`. Each issued record supplies `run`, `attempt`, and `expected`; each received record supplies `run`, `attempt`, and `observed`. Pairing keys should be recorded independently on each side. CaseLantern checks the supplied data and does not authenticate the evidence producers or prove their independence.

- One exact, case-sensitive `(run, attempt)` on each side and two nonblank markers make a pair assessable. Duplicate keys, missing counterparts, and absent, blank, or null keys or markers remain coverage gaps. Surrounding whitespace in a nonblank key or marker is significant.
- A marker mismatch produces a behavioral lead with one JSON Pointer per source record. A pointer uses the zero-based array offset, while its display alias uses a one-based record number. Source aliases and the SHA-256 of the original document allow the analyst to locate evidence without including marker or attempt text in either report.
- A reported `h2` or `h2c` backend with `async_at_close: true` is retained as context. Edge protocol and HTTP status are accepted as optional context in the input. They do not generate a finding or establish backend behavior.
- Both arrays are required and can be empty. The importer enforces the existing 32 MiB document limit, a limit of 10,000 rows per array, and bounds of 128 UTF-8 bytes for each key and 512 for each marker. It rejects unknown properties, duplicate JSON properties, invalid types, and null array entries.

The sample yields **10 issued records, 9 received records, 5 assessable pairs, 3 equal pairs, 2 mismatch leads, 5 unassessable issued records, 1 unmatched received record, and 1 lifecycle context record**. With incomplete pairing, the report shows partial coverage. If there are no assessable pairs, it shows unavailable coverage. Applicability, installation, restart, and verification remain unknown. A response integrity lead needs independent investigation before attribution to this CVE.

The proposal YAML remains a research artifact. Runtime inventory and vendor backport classification, route exposure, and independent verification of a deployed fix are separate evidence capabilities.


Pairing reasons use a fixed order for issued rows: unusable key, duplicate key on either side, absent received counterpart, absent expected marker, then absent observed marker. Each issued row contributes to exactly one reason or to one assessable pair. Received rows are counted separately, with unusable keys first, keys absent from issued records as orphans, duplicate keys as ambiguous, then missing observed or expected markers. The respective reason counts and assessable pairs account for every row on each side.

For every mismatch, the report classifies the same issued record as having both reported backend HTTP/2 and async activity at close, contrary context, or unknown context. An HTTP/1 backend or an explicit false async value is contrary; incomplete context is unknown. These observations do not establish causation. JSON Schema length constraints count Unicode characters, while the importer additionally enforces the documented UTF-8 byte limits for keys, markers, and edge.
