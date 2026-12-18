#!/usr/bin/env python3
"""Create unsigned candidate evidence for archives built from the current commit."""
import hashlib
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: candidate.py ARCHIVES NEW-EVIDENCE-DIR SYFT")
    archives, output, syft = map(Path, sys.argv[1:])
    output.mkdir(mode=0o700)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain"], text=True).strip():
        raise SystemExit("source tree is not clean")
    shutil.copyfile("docs/sbom/go-modules.spdx.json", output / "source-modules.spdx.json")
    modules = subprocess.check_output(["go", "list", "-m", "-f", "{{.Path}} {{.Version}} {{.Sum}} {{.GoModSum}}", "all"])
    (output / "modules.txt").write_bytes(modules)
    records = []
    with tempfile.TemporaryDirectory(prefix="caselantern-candidate-") as tmp:
        for osname in ("darwin", "linux", "windows"):
            for arch in ("amd64", "arm64"):
                name = f"caselantern_0.6.0_{osname}_{arch}.zip"
                archive = archives / name
                binary_name = "caselantern.exe" if osname == "windows" else "caselantern"
                binary = Path(tmp) / f"{osname}-{arch}-{binary_name}"
                with zipfile.ZipFile(archive) as z:
                    if z.namelist().count(binary_name) != 1:
                        raise ValueError("missing or duplicated executable")
                    binary.write_bytes(z.read(binary_name))
                sbom = output / f"{osname}-{arch}.spdx.json"
                env = os.environ.copy()
                env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
                subprocess.run([str(syft), "scan", f"file:{binary}", "--quiet", "-o", f"spdx-json={sbom}"], env=env, check=True)
                subprocess.run(["go", "run", "./tools/sbomcheck", str(sbom)], check=True)
                doc = json.loads(sbom.read_text())
                binary_sha = digest(binary)
                if not any(p.get("versionInfo") == "sha256:" + binary_sha for p in doc.get("packages", [])):
                    raise ValueError("SBOM does not identify executable digest")
                if not any(p.get("name") == "stdlib" for p in doc.get("packages", [])):
                    raise ValueError("SBOM missing Go standard-library identity")
                build_info = subprocess.check_output(["go", "version", "-m", str(binary)], text=True)
                records.append({"target": f"{osname}/{arch}", "archive": name, "archive_sha256": digest(archive),
                                "executable": binary_name, "executable_sha256": binary_sha,
                                "sbom": sbom.name, "sbom_sha256": digest(sbom),
                                "go_binary_metadata": build_info.splitlines()[1:]})
    info = {"schema": "caselantern-candidate-build/v1alpha1", "unsigned": True,
            "source_git_object_format": subprocess.check_output(["git", "rev-parse", "--show-object-format"], text=True).strip(),
            "source_commit": revision, "go_version": subprocess.check_output(["go", "version"], text=True).strip(),
            "toolchain_archive_sha256": os.environ.get("CANDIDATE_GO_ARCHIVE_SHA256", "unknown"),
            "syft_version": subprocess.check_output([str(syft), "version", "-o", "json"], text=True).strip(),
            "syft_binary_sha256": digest(syft), "go_binary_sha256": digest(shutil.which("go")),
            "python_version": platform.python_version(), "builder_platform": platform.platform(),
            "go_mod_sha256": digest("go.mod"), "go_sum_sha256": digest("go.sum"),
            "module_graph_sha256": digest(output / "modules.txt"),
            "source_sbom_sha256": digest(output / "source-modules.spdx.json"), "artifacts": records}
    (output / "candidate-build.json").write_text(json.dumps(info, indent=2) + "\n")


if __name__ == "__main__":
    main()
