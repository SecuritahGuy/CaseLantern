# Advisory packs

CaseLantern advisory packs are offline YAML definitions. Version `advisory/v1alpha1` is intentionally strict: unknown keys, duplicate keys or check IDs, aliases, anchors, tags, merge keys, multiple documents, coercible non-string values, excessive sizes, and unsupported data capabilities are rejected. Pack errors are reported with a generic safe diagnostic. Each accepted pack is SHA-256 hashed from its original bytes.

Replay providers currently support `iis.w3c` and `nginx.jsonl`. Checks are declarative exact matches over `client.ip` or `user_agent`; IP values are parsed and IPv4-mapped IPv6 values are normalized. User-agent values compare exactly. Unsupported fields or log formats need an explicit reviewed provider mapping and will not be guessed from arbitrary input.

The `pilot/v1` documents in `reference/replay/iis.yaml` and `reference/replay/nginx.yaml` remain historical design examples. Production packs use `advisory/v1alpha1`, require owner and purpose metadata, and identify a version. See the [IIS training pack](../packs/iis-training/pack.yaml), [NGINX training pack](../packs/nginx-training/pack-v0.1.0.yaml), and [local schema](advisory-pack-v1alpha1.schema.json).

Validate and replay are offline:

```sh
caselantern validate --pack packs/iis-training/pack.yaml
caselantern replay --pack packs/iis-training/pack.yaml \
  --input reference/replay/iis.log \
  --start 2026-12-16T00:00:00Z --end 2026-12-16T04:00:00Z \
  --out ./replay-report

caselantern replay --pack packs/nginx-training/pack-v0.1.0.yaml \
  --input reference/replay/nginx.jsonl \
  --start 2026-12-16T01:42:19Z --end 2026-12-16T03:00:00Z \
  --out ./nginx-report

caselantern replay --pack packs/nginx-training/pack-v0.2.0.yaml \
  --input reference/replay/nginx.jsonl \
  --start 2026-12-16T01:42:19Z --end 2026-12-16T03:00:00Z \
  --out ./nginx-peer-update-report
```

The two NGINX packs keep the same pack ID and checks, but have separate versions and digests. Version `0.1.0` looks for peer `192.0.2.44`; version `0.2.0` changes only that peer to `203.0.113.9`. The first pack finds one row with two checks. The second finds two rows with one check each. Both use the unchanged fixture and replay binary. The expected results and source digest are recorded in [`nginx.expected.json`](../reference/replay/nginx.expected.json).

## Custom NGINX JSON Lines format

CaseLantern supports the synthetic JSON Lines layout in [`reference/replay/nginx.jsonl`](../reference/replay/nginx.jsonl). Each physical line is one JSON object. The reader uses `time_iso8601` (an RFC3339 timestamp with an offset), `remote_addr` (an IP address string), and `http_user_agent` (an exact-match string). `http_user_agent` may be absent or `null`; that row can still match its IP and the report shows incomplete user-agent coverage. Missing or invalid time cannot be placed in the analysis window. Missing, null, mistyped, or invalid IP values lower IP coverage; a valid user-agent match can still be retained. Unknown fields are ignored and never copied to reports. Duplicate keys, malformed JSON, extra JSON values after an object, and oversized lines are counted as skipped evidence.

Example (synthetic):

```json
{"time_iso8601":"2026-12-15T20:42:19-05:00","remote_addr":"192.0.2.44","http_user_agent":"TrainingClient/1.0"}
```

That timestamp is reported as `2026-12-16T01:42:19Z`. The fixture is a custom JSON Lines layout, not the default NGINX combined log format. The reader does not parse combined logs.

On macOS or Linux, reproduce the synthetic replay benchmarks after building the CLI:

The benchmark helper requires a source checkout.

```sh
python3 tools/benchmark_replay.py ./caselantern
```

The script reports row count, exact file size, replay elapsed time, and peak resident memory for each child process. Generated records use reserved documentation addresses and do not match the training pack. Measure cumulative Go allocations for the same two sizes with `go test ./internal/replay -run '^$' -bench BenchmarkReplayNGINXSyntheticSizes -benchmem -benchtime=1x`.

Window bounds must be RFC3339 timestamps with explicit offsets and are inclusive. Reports contain line numbers, safe check IDs, pack and input digests, UTC analysis bounds, counters, and evidence coverage. They omit raw log fields, paths, and original collection time. `--max-records` limits retained matching records without stopping the scan or changing the input digest and total counters.

A new source format should be added as a bounded parser/provider that produces the shared typed match records and coverage counters, then pass them through the existing report model and renderer. Advisory definitions should declare supported capabilities, not implement a second matcher or report engine.

## Check evidence and matches

Each replay report identifies the input format, review family, pack ID and version, and SHA-256 digests of the original pack and input bytes. A review family is guidance metadata and does not authorize a change.

For the IIS example, `training-peer` has six assessable client IP values in six in-window rows and two hits. `training-agent` has three assessable user agents, three unavailable values, and one hit. The two matching records are at physical lines 5 and 9; line 5 matches both checks and remains one record. The HTML check table distinguishes missing evidence from a usable value with zero hits. Source-wide coverage also reflects malformed and out-of-window rows. Retention caps limit displayed findings without stopping the scan or changing counts.

The published JSON Schema checks structure, supported fields, and source/review pairings. Use `caselantern validate` as well: it enforces UTF-8 byte limits, strict YAML syntax, duplicate IDs, nonblank values, IP parsing and normalization, and provider semantics.

## Bind a pack to an advisory

An advisory map names the investigation subject and pins one or more reviewed packs. Each invocation evaluates one mapping and one input.

```sh
caselantern validate --advisory packs/advisory-training/web-1.0.0.yaml --pack packs/iis-training/pack.yaml
caselantern replay --advisory packs/advisory-training/web-1.0.0.yaml --pack packs/iis-training/pack.yaml \
  --input reference/replay/iis.log --start 2026-12-16T00:00:00Z --end 2026-12-16T04:00:00Z --out ./bound-iis
```

The [map schema](advisory-map-v1alpha1.schema.json) describes `advisory-map/v1alpha1`. The advisory ID is case-sensitive, and the map revision and digest identify the supplied document. Each mapping pins the pack ID, version, original-byte SHA-256, source, and review family. The CLI validates every mapping and binds exactly one entry to the selected pack before reading the log. Unselected packs need not be present. Matching a digest establishes byte identity, not signer authentication or freshness. A shared advisory ID does not link assets or findings, establish applicability, or claim coverage of unselected mappings.
