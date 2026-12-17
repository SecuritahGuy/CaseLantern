# Local change handoff and verification

CaseLantern keeps assessment, proposal, external execution claims, and verification separate. It has no apply command. A plan can be handed to a service owner or the operator's approved change system; the tool never submits, approves, or executes it.

## 1. Create a review plan

Create a `change-plan-request/v1alpha1` JSON file. Use an organization-approved asset alias rather than a host name. Supply the facts timestamp and the digests of the policy, content, and assessment that informed the proposal. `acceptance_checks` contains stable check IDs that the external system must report individually.

```json
{
  "schema": "change-plan-request/v1alpha1",
  "case_id": "case-training-01",
  "asset": {"status":"confirmed","id":"asset-training-01"},
  "component_id":"iis-site-001",
  "advisory_id":"ADV-training-01",
  "facts_as_of":"2026-12-16T01:00:00Z",
  "applicability":"applicable",
  "policy_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "content_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "evidence_sha256":"8b22e4f7521d88be5d9f1e577afc67200e4fc3a9182e7aa9afdf8a491a5d7cbc",
  "package_id":"iis-servicing",
  "current_revision":"1.0.0",
  "target_revision":"1.1.0",
  "intended_outcome":"target revision installed and active",
  "blockers":[],
  "responsible_team":"windows-operations",
  "recovery_route":"approved recovery ticket",
  "acceptance_checks":["package-version","component-active"],
  "expires_at":"2026-12-18T00:00:00Z",
  "max_fact_age_hours":24
}
```

```sh
caselantern plan --input plan-request.json --created-at 2026-12-16T02:00:00Z --out plan.json
```

The command exclusively creates `plan.json`. `actionable: true` means the facts, applicability, identity, and expiry permit service-owner review. It does not mean approved or safe to execute. Missing identity, unknown applicability, stale or future facts, equal target/current revisions, expired plans, and supplied blockers make the plan non-actionable. Review freshness is computed from `facts_as_of`, `created_at`, and `max_fact_age_hours`.

## 2. Import an external receipt

A `change-receipt/v1alpha1` file is a claim from an external job. It must identify the exact plan bytes by SHA-256, target asset, package revision, external job, completion time, provenance, and one outcome for every acceptance check.

```sh
caselantern receipt --plan plan.json --input receipt.json --assessment reference/iis/full.json --out receipt-review
```

`--assessment` is optional and accepts an original supported assessment JSON file. The example plan uses the SHA-256 of the included synthetic IIS assessment. For your own plan, set `evidence_sha256` to the SHA-256 of the exact original assessment bytes, including whitespace. An attachment must match that digest or the command rejects it before creating output. A report with a matching attachment retains the baseline findings and incident status. A report without an attachment records `prior_findings_not_supplied`. A receipt for another asset is recorded as rejected and unlinked; verification remains `unknown`. A changed package revision, expired plan, non-actionable plan, or incomplete check list requires a new review. Where a receipt or fresh observation reports a package revision different from the plan, verification details separately set `changed_since_planning`. Partial receipts retain each item's outcome. A pending restart stays visible unless the observation reports a boot after receipt completion.

## 3. Verify with fresh evidence

A `verification-observation/v1alpha1` file records the source's asset and component claims, observed package revision, active state, observation time, optional boot time, evidence digest, and source ID. It contains no host path or raw event data.

```sh
caselantern verify --plan plan.json --receipt receipt.json --observation verification.json --assessment reference/iis/full.json --out verification-review
```

The observation must be for the same asset and component, name the planned package revision, and occur after receipt completion. Completion must fall before plan expiry. Completion exactly at expiry requires a new review. The commands evaluate against current UTC, flag future completion and observation times, and reject a boot timestamp after its observation for verification purposes. A later boot without active component evidence reports `restart_observed_protection_unverified`. Matching fresh evidence for the active target revision reports `verified`. Active component evidence can coexist with an outstanding restart. `observed_at` is the provider's reported time. `evaluated_at` is when CaseLantern checked the claims. Observations do not age out because the result represents a historical claim and cannot establish current posture. Existing investigation findings and `incident: review_required` remain open.

The report records the actual evaluated plan digest separately from the plan digest claimed by the receipt. It also identifies exact receipt and observation document bytes. The underlying observation evidence digest is a provider claim. CaseLantern does not read those underlying bytes. An attached baseline retains its separately checked `input_sha256`. Both JSON and HTML identify the claims as unauthenticated. Each receipt item must supply a boolean `restart_pending`, including when false.

Receipt import is stateless. Re-importing the same receipt produces the same receipt digest and one set of item claims; it cannot add a second completed change. These contracts are strict, bounded JSON with duplicate-key and unknown-property rejection. Their published schemas are in [change-management-v1alpha1.schema.json](change-management-v1alpha1.schema.json). Receipts and observations remain provider-reported claims and are not authenticated by CaseLantern.
