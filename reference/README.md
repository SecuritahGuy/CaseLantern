# Synthetic evidence and expected results

These examples contain synthetic data. Input bytes are preserved on checkout so recorded SHA-256 values remain meaningful.

- `tomcat/response-integrity.json` compares ten issued and nine received responses. Five pairs are assessable, three match, two differ, and coverage is partial. See the [Tomcat guide](../docs/TOMCAT_RESPONSE_INTEGRITY.md).
- `evidence/windows-assessment-v1alpha1.json` demonstrates the saved Windows evidence contract, including capability gaps and large event identifiers. See the [Windows guide](../docs/WINDOWS_EVIDENCE.md).
- `iis/full.json` contains a repeated finding that reconciles to one record with two references. `iis/archives.json` contains two preserved archives with distinct records. The remaining IIS files exercise empty, disagreement, truncation, invalid, and upstream-shaped cases. `iis/expected.json` records the expected outcomes. These are synthetic projections, not genuine upstream exports. See the [upstream mapping](../docs/UPSTREAM.md).
- `replay/iis.log` is a W3C example. `replay/nginx.jsonl` uses a custom NGINX JSON Lines layout; `replay/nginx.expected.json` records the expected results. Use the runnable packs under [packs](../packs/) and the [pack guide](../docs/ADVISORY_PACKS.md).

The `replay/iis.yaml` and `replay/nginx.yaml` files use the legacy `pilot/v1` format and are source fixtures. The executable accepts the versioned packs under `packs/`. The other IIS fixtures are included in the source checkout for regression tests.
