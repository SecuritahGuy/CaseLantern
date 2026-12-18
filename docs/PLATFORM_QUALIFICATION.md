# Archive qualification procedure

Use a clean, disposable system and an ordinary user account. Record the operating system version and architecture, user privileges, source commit, archive SHA-256 and executable SHA-256. Verify the archive against an independently trusted manifest before extraction. These candidate archives are unsigned; a checksum obtained alongside an archive does not prove its origin.

Disconnect networking using the lab's approved procedure and use a system with no Go toolchain installed. The archive includes a Python 3 qualification script; Python is a test prerequisite, not a CaseLantern runtime dependency. From the extracted archive root, run the following, replacing the archive path and full commit. On Windows, run the same command in PowerShell with the local Python launcher and a Windows path.

```sh
python3 tools/release/qualify.py --archive /path/to/candidate.zip --source FULL_COMMIT_SHA --candidate-record /path/to/candidate-build.json --unprivileged-attested --network-disabled-attested --no-go-attested > qualification.json
```

Only pass the attestation flags after independently checking those conditions. The script cannot determine whether networking is actually disconnected, whether Go is installed elsewhere, or whether a Windows user has administrative privileges; record that evidence alongside its JSON result. The script does not change network settings or request elevation.

The procedure checks version and help, saved Windows evidence and Tomcat imports, IIS and NGINX direct replay, two-source case replay and child digests, malformed-input rejection, and preservation of a sentinel in a pre-existing output directory. It uses synthetic fixtures and new temporary directories. Review `qualification.json`, the recorded conditions and the platform's application security controls before claiming qualification. A native execution with network enabled or a toolchain installed is useful evidence but does not satisfy the disconnected clean-system gate.

The script checks the archive and executable digests against the supplied candidate record, checks the source and native target, and compares every used fixture with its archive member before execution. The candidate record must be obtained through a trusted channel; it is not itself an authenticated attestation.
