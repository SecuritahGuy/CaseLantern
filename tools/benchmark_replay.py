#!/usr/bin/env python3
"""Measure elapsed time and peak child RSS for synthetic NGINX replay sizes."""
import json
import os
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROW = json.dumps({
    "time_iso8601": "2026-12-16T01:00:00Z",
    "remote_addr": "198.51.100.9",
    "http_user_agent": "SyntheticBrowser/1.0",
}, separators=(",", ":")).encode() + b"\n"
SIZES = (100_000, 500_000)


def measure_child(binary, log, output):
    command = [
        binary, "replay", "--pack", "packs/nginx-training/pack-v0.1.0.yaml",
        "--input", log, "--start", "2026-12-16T00:00:00Z",
        "--end", "2026-12-16T02:00:00Z", "--analysis-time", "2026-12-16T03:00:00Z",
        "--max-records", "1", "--out", output,
    ]
    started = time.perf_counter()
    run = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)
    elapsed = time.perf_counter() - started
    if run.returncode != 0:
        raise SystemExit(run.stderr or run.stdout or f"replay exited {run.returncode}")
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    peak = int(rss if sys.platform == "darwin" else rss * 1024)
    print(json.dumps({"elapsed_seconds": elapsed, "peak_rss_bytes": peak}))


def main():
    if os.name != "posix":
        raise SystemExit("peak RSS measurement requires a POSIX host")
    if len(sys.argv) > 1 and sys.argv[1] == "--measure-child":
        measure_child(str(Path(sys.argv[2]).resolve()), sys.argv[3], sys.argv[4])
        return
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "./caselantern").resolve()
    if not binary.is_file():
        raise SystemExit("build caselantern first and pass its path")
    with tempfile.TemporaryDirectory(prefix="caselantern-benchmark-") as temp:
        root = Path(temp)
        for rows in SIZES:
            log = root / f"nginx-{rows}.jsonl"
            with log.open("wb") as stream:
                for _ in range(rows):
                    stream.write(ROW)
            output = root / f"report-{rows}"
            run = subprocess.run(
                [sys.executable, __file__, "--measure-child", str(binary), str(log), str(output)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
            if run.returncode != 0:
                raise SystemExit(run.stderr or run.stdout or "benchmark child failed")
            result = json.loads(run.stdout)
            print(f"rows={rows} bytes={log.stat().st_size} elapsed_seconds={result['elapsed_seconds']:.6f} peak_rss_bytes={result['peak_rss_bytes']}")


if __name__ == "__main__":
    main()
