#!/usr/bin/env python3
"""Recompute candidate identities from downloaded bytes; records are not signatures."""
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile

TARGETS = {f"{osname}/{arch}" for osname in ("darwin", "linux", "windows") for arch in ("amd64", "arm64")}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_member(z, name):
    if z.namelist().count(name) != 1:
        raise ValueError("missing or duplicate archive member: " + name)
    return z.read(name)


def inventory(doc, binary_sha, expected_root):
    packages = doc.get("packages")
    if doc.get("spdxVersion") != "SPDX-2.3" or not isinstance(packages, list):
        raise ValueError("invalid SBOM structure")
    roots = [p for p in packages if p.get("versionInfo") == "sha256:" + binary_sha]
    if len(roots) != 1 or roots[0].get("name") != expected_root or not any(c.get("algorithm") == "SHA256" and c.get("checksumValue") == binary_sha for c in roots[0].get("checksums", [])):
        raise ValueError("SBOM binary association mismatch")
    normalized = []
    for p in packages:
        if p is roots[0]:
            continue
        refs = sorted(r.get("referenceLocator", "") for r in p.get("externalRefs", []) if r.get("referenceType") == "purl")
        checks = sorted((c.get("algorithm"), c.get("checksumValue")) for c in p.get("checksums", []))
        normalized.append((p.get("name", ""), p.get("versionInfo", ""), p.get("licenseConcluded", ""), p.get("licenseDeclared", ""), tuple(refs), tuple(checks)))
    if not any(p[0] == "stdlib" for p in normalized):
        raise ValueError("SBOM missing standard library")
    return sorted(normalized)


def verify_worker(root, expected_source=None):
    root = Path(root)
    record = json.loads((root / "evidence/candidate-build.json").read_bytes())
    source = record.get("source_commit", "")
    if not re.fullmatch(r"[0-9a-f]{64}", source) or (expected_source and source != expected_source):
        raise ValueError("source mismatch")
    if record.get("schema") != "caselantern-candidate-build/v1alpha1" or record.get("unsigned") is not True or record.get("source_git_object_format") != "sha256":
        raise ValueError("invalid build record")
    rows = record.get("artifacts", [])
    targets = [r.get("target") for r in rows]
    if len(targets) != 6 or set(targets) != TARGETS:
        raise ValueError("missing, duplicate, or unexpected target")
    for name, field in (("modules.txt", "module_graph_sha256"), ("source-modules.spdx.json", "source_sbom_sha256")):
        if digest((root / "evidence" / name).read_bytes()) != record.get(field):
            raise ValueError("evidence digest mismatch: " + name)
    verified = {}
    for row in rows:
        osname, arch = row["target"].split("/")
        binary = "caselantern.exe" if osname == "windows" else "caselantern"
        archive = f"caselantern_0.6.0_{osname}_{arch}.zip"
        sbom = f"{osname}-{arch}.spdx.json"
        if (row.get("archive"), row.get("executable"), row.get("sbom")) != (archive, binary, sbom):
            raise ValueError("unexpected artifact name")
        archive_bytes = (root / "archives" / archive).read_bytes()
        if digest(archive_bytes) != row.get("archive_sha256"):
            raise ValueError("archive digest mismatch: " + archive)
        with zipfile.ZipFile(root / "archives" / archive) as z:
            executable = unique_member(z, binary)
            build = json.loads(unique_member(z, "BUILD.json"))
            if build.get("source_commit") != source or build.get("target") != row["target"]:
                raise ValueError("archive build identity mismatch")
            for name, field in (("go.mod", "go_mod_sha256"), ("go.sum", "go_sum_sha256")):
                if digest(unique_member(z, name)) != record.get(field):
                    raise ValueError("archive input digest mismatch: " + name)
        binary_sha = digest(executable)
        if binary_sha != row.get("executable_sha256"):
            raise ValueError("executable digest mismatch")
        sbom_bytes = (root / "evidence" / sbom).read_bytes()
        if digest(sbom_bytes) != row.get("sbom_sha256"):
            raise ValueError("SBOM digest mismatch")
        inv = inventory(json.loads(sbom_bytes), binary_sha, f"{osname}-{arch}-{binary}")
        verified[row["target"]] = (digest(archive_bytes), binary_sha, inv)
    return record, verified


def compare(a, b, expected_source=None):
    ar, av = verify_worker(a, expected_source)
    br, bv = verify_worker(b, expected_source)
    for key in ("source_commit", "go_mod_sha256", "go_sum_sha256", "module_graph_sha256", "toolchain_archive_sha256"):
        if ar.get(key) != br.get(key):
            raise ValueError("build input mismatch: " + key)
    if av != bv:
        raise ValueError("verified artifact or inventory mismatch")
    return av


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: verify_candidate.py WORKER-A WORKER-B SOURCE-SHA")
    compare(sys.argv[1], sys.argv[2], sys.argv[3])
    print("Verified six archives, executables, SBOM associations and inventories across workers.")


if __name__ == "__main__":
    main()
