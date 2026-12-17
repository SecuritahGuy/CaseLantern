# Test data for CaseLantern

All records here are synthetic. No production logs, credentials or indicators are required. Use the parent directory of reference as the project root. The Markdown instructions are the deliverable. These files give Codex concrete input and expected results.

## Saved Windows evidence

`evidence/windows-assessment-v1alpha1.json` is a synthetic example of the versioned saved-evidence contract. It includes a preserved archive identity, unknown collection time, a separate analysis time, successful and unavailable capability outcomes, a localized ambiguous label, a stable component, large event identifiers, duplicate references, escaped labels, and private notes that must not appear in reports. See [`docs/WINDOWS_EVIDENCE.md`](../docs/WINDOWS_EVIDENCE.md).

## M1 importer

The seven initial files listed in iis/expected.json are deliberately small projections of fields used by IIS Sentinel at e6fad2aa. `upstream-shaped.json` adds a synthetic projection using source field names reviewed at that pinned commit, including `FileEvidence.Files.Path`/`Sha256` and full coverage counters. These hand-authored inputs are not a genuine export and do not certify end-to-end compatibility. Treat expected.json as test assertions only. Preserve bytes on checkout so SHA-256 comparisons remain meaningful; this repository marks all `reference/**` fixtures `-text` in `.gitattributes`.

- full.json repeats the same record under the aggregate and location arrays. Count it once and preserve both pointers.
- archives.json intentionally reuses an integer greater than 2^53 in two different archive paths.
- empty.json has no usable events and an unavailable catalog.
- disagreement.json requires the union of aggregate and location findings plus a warning.
- truncated.json retains two leads even though a source stopped early.
- unknown.json and duplicate.json must fail. The duplicate key is intentional. Never normalize it with an automatic formatter.
- The string PRIVATE_FIXTURE_DO_NOT_EXPORT marks data that cannot appear in output. Do not implement marker-specific redaction. Use a positive field allowlist.

The source digest in expected.json covers each input file. Each successful case expects the stated unique_records, incident and coverage values in report.json. Failures expect no successful report. Treat the assertion field as supplemental review guidance.

## M2 and M3 replay

The two YAML files under replay are examples from the earlier Python experiment. They use pilot/v1. Convert them to the new schema in a separate packs directory during M2 and M3, add required metadata and keep these original examples as fixtures. They are never executable instructions.

Use the inclusive window from 2026-12-16T00:00:00Z to 2026-12-16T04:00:00Z. See ROADMAP.md for assertions. The NGINX input uses a custom JSON Lines format. Its first record occurs at the same instant as IIS line 5. The records come from separate examples.
