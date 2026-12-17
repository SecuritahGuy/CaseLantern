# CVE-2026-136989 advisory evaluation, 2026-12-17

CaseLantern 0.6.0 at `f2b3833` accepted operator-supplied, synthetic Tomcat change claims through the existing plan, receipt, and verification commands. Direct Tomcat inventory, route evidence, and response integrity analysis require new evidence providers. The supplied research proposal remains outside the production pack catalog. A subsequent [offline response integrity importer](TOMCAT_RESPONSE_INTEGRITY.md) supports a versioned JSON envelope for the paired synthetic evidence.

Apache tracks this as a request/response mix-up issue. The Apache advisory pages confirm the following original Apache release boundaries. A vendor build or backport needs its own disposition.

| Branch | First affected | First fixed | Source |
| --- | --- | --- | --- |
| 9.0 | 9.0.92 | 9.0.125 | [Apache Tomcat 9 advisories](https://tomcat.apache.org/security-9.html#Fixed_in_Apache_Tomcat_9.0.125) |
| 10.1 | 10.1.27 | 10.1.63 | [Apache Tomcat 10 advisories](https://tomcat.apache.org/security-10.html#Fixed_in_Apache_Tomcat_10.1.63) |
| 11.0 | 11.0.0-M23 | 11.0.30 | [Apache Tomcat 11 advisories](https://tomcat.apache.org/security-11.html#Fixed_in_Apache_Tomcat_11.0.30) |

## Research fixtures

The ZIP SHA-256 is `418101ef1e5fa2eef6e9758dcfc5f45a323fe40308959a4a7aea4221284ae66e`. Its ten listed checksums matched, and the enclosed proposal matched the separately supplied YAML byte for byte (SHA-256 `941159a8d44fcf1898719ac98c13a9d17fcd2b62c2304f837f82eb28c6350397`). These checks identify the supplied bytes. The kit has no trusted signature.

After reviewing the fixture checkers, ran `python3 -B -u check_fixtures.py` against the supplied synthetic files with network access denied. All four tests passed.

- The 30 version vectors matched the proposal's expected classifications.
- Ten issued and nine received rows yielded five assessable pairs. Three matched and two differed, at issued/received line pairs `(2, 1)` and `(8, 6)`. Five issued rows were unassessable and one received row was unmatched. The lifecycle context at issued line 3 was not an integrity mismatch.
- Synthetic XML checks accepted one complete report and rejected 12 controls. This did not execute the Apache tests or validate a Tomcat deployment.

## CaseLantern CLI

`validate --pack` and `replay --pack` rejected `proposal/tomcat-v1` with exit 2 and `pack_rejected`. `import --input` rejected the raw issued JSONL with exit 2 and created no output. A static IP or user-agent replay cannot establish the applicability or integrity conclusions requested by the proposal.

For the separate change workflow, created one synthetic asset and component, an operator-supplied applicability claim, and a plan for Apache Tomcat `10.1.62` to `10.1.63`. The plan SHA-256 linked the receipt. The receipt and observations were created as synthetic documents. No assessment was attached. The plan clock was 2026-12-16 01:00 UTC, with receipt completion at 02:00 UTC and observation at 03:00 UTC.

| Scenario | CaseLantern result |
| --- | --- |
| Plan with confirmed synthetic identity and supplied applicability | Ready for owner review, zero blockers |
| Linked successful receipt with explicit `restart_pending: false` | `pending_verification` |
| Same asset and component reported active at `10.1.63` | `verified`, `active_target_revision_observed` |
| Same asset and component still reported `10.1.62` | `requires_new_review`, `observation_package_mismatch` |
| Different asset reported active at the target revision | `unknown`, `observation_target_mismatch` |

Each verification report labeled the provider claims unauthenticated, distinguished the reported evidence digest from the observed document digest, and kept the incident `undetermined` with zero findings and `prior_findings_not_supplied`. The kit's two synthetic mismatches remain separate review leads. No server or client workload was started.

The evaluation demonstrates that the change workflow can carry a different advisory after a human supplies the applicability and runtime claims. It does not demonstrate content-only onboarding or an engineering time saving. A future provider evaluation would need an independently reviewed inventory contract, route-scoped evidence, and adjudication of preserved integrity records. A reported fixed runtime does not establish historical response integrity or rollout coverage.
