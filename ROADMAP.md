# Engineering priorities

CaseLantern operates offline, preserves evidence provenance, and keeps investigation findings independent from change verification. Input providers map evidence into the shared report model. Signed content identifies its signer and bytes under an operator-controlled trust policy; it does not authorize a system change.

- Validate genuine sanitized IIS Sentinel assessment and preserved-event exports against the pinned upstream revision. Compare a live IIS-installed host and standard-user collection separately from the existing LocalSystem lab result. One saved export produced equivalent Windows, macOS, and Linux reports at a single analyzer revision. See [Windows lab validation](docs/WINDOWS_LAB_VALIDATION.md) and [upstream mapping](docs/UPSTREAM.md).
- Expand content-only acceptance cases as providers and check types are added. Keep binary, input bytes, and analysis window fixed while changing reviewed pack content, then verify provenance, field availability, and findings.
- Evaluate Tomcat runtime inventory, route-scoped exposure, and deployment verification against independently reviewed evidence. Keep the existing response-integrity leads open after a component is verified. See [Tomcat response integrity](docs/TOMCAT_RESPONSE_INTEGRITY.md).
- Complete the signed-content trust lifecycle, including key provisioning, revocation distribution, downgrade protection, compatibility enforcement, and a disconnected-machine test. Public packs require authenticated distribution. See [content distribution](docs/CONTENT_DISTRIBUTION.md).
- Qualify supported OS versions on clean systems and verify actual archives without a toolchain or network. Complete dependency inventory, provenance, release signing and key recovery. Review Windows signing and macOS signing and notarization before distribution. See [platform support](docs/PLATFORM_SUPPORT.md).

Privileged execution requires a separate product and security decision. Inspection, proposal, approval, execution, and verification must remain separate.

A separate advisory identity can name multiple single-source mappings. Initial case replay is implemented with explicit asset aliases, a pinned scope and window, repeated-input indicators, missing-source reporting, and independent child reports. Correlation and event joining remain future design questions.
