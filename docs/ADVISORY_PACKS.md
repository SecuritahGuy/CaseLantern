# Advisory packs

CaseLantern advisory packs are offline YAML definitions. Version `advisory/v1alpha1` is intentionally strict: unknown keys, duplicate keys or check IDs, aliases, anchors, tags, merge keys, multiple documents, coercible non-string values, excessive sizes, and unsupported data capabilities are rejected. Pack errors are reported with a generic safe diagnostic. Each accepted pack is SHA-256 hashed from its original bytes.

The first replay provider is `iis.w3c`. Checks are declarative exact matches over `client.ip` or `user_agent`; IP values are parsed and IPv4-mapped IPv6 values are normalized. User-agent values compare exactly. Unsupported fields or log formats need an explicit reviewed provider mapping and will not be guessed from arbitrary input.

The earlier `pilot/v1` document in `reference/replay/iis.yaml` remains a historical design example. Production packs use `advisory/v1alpha1`, require owner and purpose metadata, and identify a version. See [the training pack](../packs/iis-training/pack.yaml) and [local schema](advisory-pack-v1alpha1.schema.json).

Validate and replay are offline:

```sh
caselantern validate --pack packs/iis-training/pack.yaml
caselantern replay --pack packs/iis-training/pack.yaml \
  --input reference/replay/iis.log \
  --start 2026-12-16T00:00:00Z --end 2026-12-16T04:00:00Z \
  --out ./replay-report
```

Window bounds must be RFC3339 timestamps with explicit offsets and are inclusive. Reports contain line numbers, safe check IDs, pack and input digests, UTC analysis bounds, counters, and evidence coverage. They omit raw log fields, paths, and original collection time. `--max-records` limits retained matching records without stopping the scan or changing the input digest and total counters.

A new source format should be added as a bounded parser/provider that produces the shared typed match records and coverage counters, then pass them through the existing report model and renderer. Advisory definitions should declare supported capabilities, not implement a second matcher or report engine.
