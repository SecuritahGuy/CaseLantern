# M3 replay review

## Fixture identity and replay counts

The committed blob for `reference/replay/nginx.jsonl` is 207 bytes. The checked-out file is also 207 bytes and has two physical lines. Both hash to `ca100ddd9936d1e34fccee9c4e455db748a52536384cd8d8778b1c2b622f32ff`. `git show HEAD:reference/replay/nginx.jsonl` has the same length, line count, and digest. The checked-out file uses LF; no CRLF conversion or other input file was involved. The previously handed-off 11-line / 1,623-byte measurement was erroneous and is not explained by the fixture or a combined count.

Both packs were run with one cgo-free binary, fresh output directories, and the inclusive window `2026-12-16T00:00:00Z` through `2026-12-16T04:00:00Z`. Each input has two physical lines, both parse as records, and both are in-window. Neither has malformed or out-of-window records. The JSON report's input digest equals the measured fixture digest.

| Pack | Pack SHA-256 | Findings | Matches / check hits | Coverage / incident |
|---|---|---|---:|---|
| NGINX v0.1 | `ffbea9dd43eed2edcb074327cfab37989fa467528cb2d8fabd1622a68d32c21f` | Line 1, `2026-12-16T01:42:19Z`, peer and agent | 1 / 2 | `read_as_reported` / `review_required` |
| NGINX v0.2 | `4acc89c4b0afa353266d41698d8c07c97cf3af614d24f17ba5a9b6baa2b568eb` | Line 1 agent; line 2 peer | 2 / 2 | `read_as_reported` / `review_required` |

The shared Go test reads [`nginx.expected.json`](../reference/replay/nginx.expected.json), verifies the input and pack digests, exact findings, counts, metrics, decisions, JSON Schema validity, and absence of private markers in emitted JSON and HTML. The CI `test` job runs `go test ./...` natively on Ubuntu, Windows, and macOS, so all three execute these same assertions. `reference/**` is marked `-text` to prevent checkout line-ending conversion from changing source fixtures or expected data. Native runs on this workstation are macOS only; Linux and Windows results await CI.

The IIS regression in the same test suite verifies six in-window rows, one outside row, two matches, three check hits, IP coverage 6/6, and agent coverage 3/6. Its display-cap test verifies that a cap of one retains one match and omits one while preserving totals, coverage, and digest.

## Synthetic replay profiles

Machine: Apple M5, macOS arm64. Each timed Go benchmark run used `-benchtime=1x -count=3`; CPU and allocation profiles were captured in separate runs. Generated inputs and profiles were kept under `/tmp`.

| Rows | Input bytes | Timings (s) | Median | Cumulative Go allocations / row |
|---:|---:|---|---:|---:|
| 100,000 | 11,000,000 | 0.0829, 0.0890, 0.0888 | 0.0888 | 153.68 MB and 2.700 M allocations total; 1,536.8 bytes and 27.0 allocations per row |
| 500,000 | 55,000,000 | 0.3909, 0.3789, 0.3880 | 0.3880 | 768.08 MB and 13.500 M allocations total; 1,536.2 bytes and 27.0 allocations per row |

These are cumulative Go allocations. Separately, the CLI harness measured process peak RSS twice: 16.70–17.09 MB at 100,000 rows and 16.68–16.99 MB at 500,000 rows. RSS is not allocated bytes and did not rise with the fivefold input increase in these runs.

The allocation profile attributes most space to `decodeNGINXRecord` (about 85% cumulative), including `decodeJSONValue`, per-line `encoding/json` decoder/token setup, and `readLine`. The CPU profile primarily sampled `syscall.rawsyscalln` plus Go runtime scheduling and file I/O; it did not identify a clear compute-heavy function to optimize. No parser rewrite or unproven micro-optimization was made. Duplicate-key checks, bounded reads, malformed-line recovery, exact typed matching, and redaction remain covered by tests.

The prior 91-second content-only edit exercise remains the only such measurement. The comparable original-toolkit baseline is unknown, and the roadmap's 50% savings target cannot be assessed. M3 adoption therefore remains an open decision; synthetic indicator substitution proves mechanics, not operational value.
