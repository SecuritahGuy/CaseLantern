#!/usr/bin/env python3
"""Exercise an extracted archive without modifying system settings."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import zipfile


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


FIXTURES = ("BUILD.json", "reference/evidence/windows-assessment-v1alpha1.json",
            "reference/tomcat/response-integrity.json", "reference/replay/iis.log",
            "reference/replay/nginx.jsonl", "reference/case/scope.json",
            "packs/iis-training/pack.yaml", "packs/nginx-training/pack-v0.1.0.yaml",
            "packs/advisory-training/web-1.0.0.yaml")


def verify_inputs(root, archive, record, source, target):
    if record.get("source_commit") != source or record.get("schema") != "caselantern-candidate-build/v1alpha1":
        raise ValueError("candidate source mismatch")
    rows = [r for r in record.get("artifacts", []) if r.get("target") == target]
    if len(rows) != 1:
        raise ValueError("missing or duplicate target in candidate record")
    row = rows[0]
    osname, arch = target.split("/")
    binary_name = "caselantern.exe" if osname == "windows" else "caselantern"
    expected_archive = f"caselantern_0.6.0_{osname}_{arch}.zip"
    if row.get("archive") != expected_archive or row.get("executable") != binary_name:
        raise ValueError("candidate target identity mismatch")
    if sha(archive) != row.get("archive_sha256"):
        raise ValueError("candidate archive digest mismatch")
    with zipfile.ZipFile(archive) as z:
        for name in (binary_name, *FIXTURES):
            if z.namelist().count(name) != 1:
                raise ValueError("missing or duplicate archive member: " + name)
            path = root / name
            if path.is_symlink() or not path.is_file() or path.read_bytes() != z.read(name):
                raise ValueError("extracted file differs from archive: " + name)
        build = json.loads(z.read("BUILD.json"))
        if build.get("source_commit") != source or build.get("target") != target:
            raise ValueError("archive source or target mismatch")
        if hashlib.sha256(z.read(binary_name)).hexdigest() != row.get("executable_sha256"):
            raise ValueError("candidate executable digest mismatch")
    return root / binary_name


def host_target():
    systems = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}
    machines = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    osname, arch = systems.get(platform.system()), machines.get(platform.machine().lower())
    if not osname or not arch:
        raise ValueError("unsupported host architecture")
    return osname + "/" + arch


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--source", required=True, help="full expected source commit")
    parser.add_argument("--candidate-record", required=True, type=Path)
    parser.add_argument("--unprivileged-attested", action="store_true")
    parser.add_argument("--network-disabled-attested", action="store_true")
    parser.add_argument("--no-go-attested", action="store_true")
    args = parser.parse_args()
    root = Path.cwd()
    record = json.loads(args.candidate_record.read_text())
    target = host_target()
    binary = verify_inputs(root, args.archive, record, args.source, target)
    checks = []
    def run(name, argv, expected=0):
        proc = subprocess.run([str(binary), *argv], capture_output=True, text=True)
        if proc.returncode != expected:
            raise RuntimeError(f"{name}: expected exit {expected}, got {proc.returncode}")
        checks.append(name)
        return proc
    with tempfile.TemporaryDirectory(prefix="caselantern-qualification-") as temp:
        tmp = Path(temp)
        version = run("version", ["version"]).stdout.strip()
        if version != "caselantern 0.6.0": raise RuntimeError("version mismatch")
        if "case replay" not in run("help", ["help"]).stdout: raise RuntimeError("help missing case replay")
        def dest(name): return str(tmp / name)
        run("windows-import", ["import", "--input", "reference/evidence/windows-assessment-v1alpha1.json", "--out", dest("windows")])
        run("tomcat-import", ["import", "--input", "reference/tomcat/response-integrity.json", "--out", dest("tomcat")])
        common = ["--start", "2026-12-16T00:00:00Z", "--end", "2026-12-16T04:00:00Z", "--analysis-time", "2026-12-17T00:00:00Z"]
        run("iis-replay", ["replay", "--pack", "packs/iis-training/pack.yaml", "--input", "reference/replay/iis.log", "--out", dest("iis"), *common])
        run("nginx-replay", ["replay", "--pack", "packs/nginx-training/pack-v0.1.0.yaml", "--input", "reference/replay/nginx.jsonl", "--out", dest("nginx"), *common])
        run("case-replay", ["case", "replay", "--scope", "reference/case/scope.json", "--advisory", "packs/advisory-training/web-1.0.0.yaml", "--pack", "iis-access=packs/iis-training/pack.yaml", "--input", "iis-access=reference/replay/iis.log", "--pack", "nginx-access=packs/nginx-training/pack-v0.1.0.yaml", "--input", "nginx-access=reference/replay/nginx.jsonl", "--analysis-time", "2026-12-17T00:00:00Z", "--out", dest("case")])
        summary = json.loads((tmp / "case/case.json").read_text())
        if summary["requested"] != 2 or summary["evaluated"] != 2 or [r["state"] for r in summary["rows"]] != ["evaluated", "evaluated"]: raise RuntimeError("unexpected case result")
        for row, matches, hits in zip(summary["rows"], (2, 1), (3, 2)):
            if row["matches"] != matches or row["hits"] != hits: raise RuntimeError("unexpected case match totals")
            if sha(tmp / "case" / row["report_json"]) != row["report_sha256"]: raise RuntimeError("child digest mismatch")
            if not (tmp / "case" / row["report_html"]).is_file(): raise RuntimeError("missing case HTML report")
        expected = {"windows": ("partial", "review_required", 1), "tomcat": ("partial", "review_required", 2),
                    "iis": ("partial", "review_required", 2), "nginx": ("read_as_reported", "review_required", 1)}
        for name, result in expected.items():
            report=json.loads((tmp / name / "report.json").read_text())
            if (report.get("coverage"), report.get("incident"), report.get("unique_records")) != result: raise RuntimeError("unexpected " + name + " report")
            if not (tmp / name / "report.html").is_file(): raise RuntimeError("missing " + name + " HTML report")
        invalid = tmp / "invalid.json"; invalid.write_text("{bad", encoding="utf-8")
        run("invalid-input", ["import", "--input", str(invalid), "--out", dest("invalid-out")], 2)
        if (tmp / "invalid-out").exists(): raise RuntimeError("invalid input left output")
        protected = tmp / "protected"; protected.mkdir(); sentinel=protected / "sentinel"; sentinel.write_text("unchanged", encoding="utf-8")
        run("existing-output", ["import", "--input", "reference/tomcat/response-integrity.json", "--out", str(protected)], 3)
        if sentinel.read_text(encoding="utf-8") != "unchanged": raise RuntimeError("sentinel changed")
    print(json.dumps({"source_commit": args.source, "archive_sha256": sha(args.archive), "executable_sha256": sha(binary),
                      "os": platform.platform(), "architecture": platform.machine(), "target": target, "uid": os.getuid() if hasattr(os, "getuid") else None,
                      "unprivileged_operator_attested": args.unprivileged_attested,
                      "network_disabled_operator_attested": args.network_disabled_attested, "no_go_operator_attested": args.no_go_attested,
                      "checks_passed": checks}, indent=2))

if __name__ == "__main__": main()
