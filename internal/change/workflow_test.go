package change

import (
	"encoding/json"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"os"
	"strings"
	"testing"
	"time"
)

var planClock = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

func testRequest() PlanRequest {
	return PlanRequest{Schema: "change-plan-request/v1alpha1", CaseID: "case-training-01", Asset: AssetIdentity{Status: "confirmed", ID: "host-training-01"}, ComponentID: "iis-component-01", AdvisoryID: "ADV-training-01", FactsAsOf: "2026-12-15T22:00:00Z", Applicability: "applicable", PolicySHA256: strings.Repeat("a", 64), ContentSHA256: strings.Repeat("b", 64), EvidenceSHA256: strings.Repeat("c", 64), PackageID: "iis-servicing", CurrentRevision: "1.0.0", TargetRevision: "1.1.0", IntendedOutcome: "install target servicing revision", Blockers: []string{}, ResponsibleTeam: "windows-operations", RecoveryRoute: "approved recovery ticket", AcceptanceChecks: []string{"package-version", "component-active"}, ExpiresAt: "2026-12-18T00:00:00Z", MaxFactAgeHours: 72}
}
func testPlan(t *testing.T, req PlanRequest, clock time.Time) (Plan, []byte) {
	t.Helper()
	p, e := CreatePlan(req, clock)
	if e != nil {
		t.Fatal(e)
	}
	b, e := json.MarshalIndent(p, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	b = append(b, '\n')
	if _, e = ParsePlan(b); e != nil {
		t.Fatal(e)
	}
	return p, b
}
func testReceipt(plan Plan, planBytes []byte) (Receipt, []byte) {
	r := Receipt{Schema: "change-receipt/v1alpha1", ReceiptID: "receipt-training-01", PlanSHA256: Hash(planBytes), AssetID: plan.Request.Asset.ID, ExternalJobID: "job-1042", PackageID: plan.Request.PackageID, PackageRevision: plan.Request.TargetRevision, CompletedAt: "2026-12-16T02:00:00Z", Provenance: "approved-servicing-system", Items: []ReceiptItem{{Check: "package-version", Outcome: "succeeded"}, {Check: "component-active", Outcome: "succeeded"}}}
	b, _ := json.Marshal(r)
	return r, b
}
func testObservation(p Plan) Observation {
	return Observation{Schema: "verification-observation/v1alpha1", AssetID: p.Request.Asset.ID, ComponentID: p.Request.ComponentID, ObservedAt: "2026-12-16T05:00:00Z", PackageID: p.Request.PackageID, PackageRevision: p.Request.TargetRevision, ComponentState: "active", BootTime: "2026-12-16T04:00:00Z", EvidenceSHA256: strings.Repeat("d", 64), Source: "fresh-windows-export"}
}

type localSchemaLoader struct{}

func (localSchemaLoader) Load(string) (any, error) { return nil, ErrInvalid }
func TestPublishedChangeSchemaAcceptsAllContracts(t *testing.T) {
	b, e := os.ReadFile("../../docs/change-management-v1alpha1.schema.json")
	if e != nil {
		t.Fatal(e)
	}
	schemaDoc, e := jsonschema.UnmarshalJSON(strings.NewReader(string(b)))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(localSchemaLoader{})
	compiler.AssertFormat()
	const uri = "urn:caselantern:schema:change-contract-test"
	if e = compiler.AddResource(uri, schemaDoc); e != nil {
		t.Fatal(e)
	}
	schema, e := compiler.Compile(uri)
	if e != nil {
		t.Fatal(e)
	}
	req := testRequest()
	p, e := CreatePlan(req, planClock)
	if e != nil {
		t.Fatal(e)
	}
	planBytes, _ := json.Marshal(p)
	receipt, receiptBytes := testReceipt(p, planBytes)
	observation := testObservation(p)
	for name, value := range map[string]any{"request": req, "plan": p, "receipt": receipt, "observation": observation} {
		raw, _ := json.Marshal(value)
		var instance any
		if e = json.Unmarshal(raw, &instance); e != nil {
			t.Fatal(e)
		}
		if e = schema.Validate(instance); e != nil {
			t.Fatalf("%s contract differs from schema: %v", name, e)
		}
	}
	_ = receiptBytes
}
func TestPlanActionabilityRequiresFreshFactsIdentityAndApplicability(t *testing.T) {
	p, _ := testPlan(t, testRequest(), planClock)
	if !p.Actionable || len(p.Blockers) != 0 {
		t.Fatalf("valid plan blocked: %+v", p)
	}
	r := testRequest()
	r.Asset = AssetIdentity{Status: "missing"}
	r.Applicability = "unknown"
	r.FactsAsOf = "2026-12-01T00:00:00Z"
	p, e := CreatePlan(r, planClock)
	if e != nil {
		t.Fatal(e)
	}
	if p.Actionable || !has(p.Blockers, "asset_identity_missing") || !has(p.Blockers, "applicability_not_confirmed") || !has(p.Blockers, "facts_stale") {
		t.Fatalf("missing prerequisites not blocked: %+v", p)
	}
}
func TestReceiptForAnotherHostIsUnlinkedAndVerificationUnknown(t *testing.T) {
	p, pb := testPlan(t, testRequest(), planClock)
	r, rb := testReceipt(p, pb)
	r.AssetID = "different-host"
	rb, _ = json.Marshal(r)
	got := Evaluate(p, pb, r, rb, nil, nil, planClock.Add(72*time.Hour))
	if got.Receipt.Linkage != "rejected" || got.Receipt.ReasonCode != "receipt_target_mismatch" || got.Verification.Status != "unknown" || got.Verification.ReasonCode != "receipt_not_linked" || len(got.Receipt.Items) != 0 {
		t.Fatalf("foreign receipt linked: %+v", got)
	}
}
func TestReceiptRequiresReviewForRevisionExpiryOrItemMismatch(t *testing.T) {
	p, pb := testPlan(t, testRequest(), planClock)
	r, rb := testReceipt(p, pb)
	r.PackageRevision = "1.2.0"
	rb, _ = json.Marshal(r)
	got := Evaluate(p, pb, r, rb, nil, nil, planClock.Add(72*time.Hour))
	if got.Verification.Status != "requires_new_review" || !got.Verification.ChangedSincePlanning {
		t.Fatalf("revision change did not require review or was not tracked: %+v", got)
	}
	req := testRequest()
	req.ExpiresAt = "2026-12-16T01:00:00Z"
	expired, pb := testPlan(t, req, planClock)
	r, rb = testReceipt(expired, pb)
	got = Evaluate(expired, pb, r, rb, nil, nil, planClock.Add(72*time.Hour))
	if got.Verification.Status != "requires_new_review" {
		t.Fatalf("expired plan accepted: %+v", got)
	}
	r, rb = testReceipt(p, pb)
	r.Items = r.Items[:1]
	rb, _ = json.Marshal(r)
	got = Evaluate(p, pb, r, rb, nil, nil, planClock.Add(72*time.Hour))
	if got.Verification.Status != "requires_new_review" || got.Receipt.ReasonCode != "receipt_checks_mismatch" {
		t.Fatalf("incomplete check list accepted: %+v", got)
	}
}
func TestPendingRestartAndRestartWithoutActiveEvidence(t *testing.T) {
	p, pb := testPlan(t, testRequest(), planClock)
	r, rb := testReceipt(p, pb)
	r.Items[0].RestartPending = true
	rb, _ = json.Marshal(r)
	got := Evaluate(p, pb, r, rb, nil, nil, planClock.Add(72*time.Hour))
	if got.Verification.Status != "pending_restart" {
		t.Fatalf("restart requirement lost: %+v", got)
	}
	o := testObservation(p)
	o.ComponentState = "unknown"
	ob, _ := json.Marshal(o)
	got = Evaluate(p, pb, r, rb, &o, ob, planClock.Add(72*time.Hour))
	if got.Verification.Status != "restart_observed_protection_unverified" {
		t.Fatalf("boot observation inferred active protection: %+v", got)
	}
}
func TestActiveTargetRevisionVerifiesButReceiptReplayIsIdempotent(t *testing.T) {
	p, pb := testPlan(t, testRequest(), planClock)
	r, rb := testReceipt(p, pb)
	o := testObservation(p)
	ob, _ := json.Marshal(o)
	one := Evaluate(p, pb, r, rb, &o, ob, planClock.Add(72*time.Hour))
	two := Evaluate(p, pb, r, rb, &o, ob, planClock.Add(72*time.Hour))
	if one.Verification.Status != "verified" || one.Receipt.ReceiptSHA256 != two.Receipt.ReceiptSHA256 || one.Receipt.ReceiptID != two.Receipt.ReceiptID || len(one.Receipt.Items) != len(two.Receipt.Items) {
		t.Fatalf("verification or idempotence failed: %+v %+v", one, two)
	}
}
func TestPartialReceiptRetainsEveryItemAndMismatchedFreshEvidenceIsUnknown(t *testing.T) {
	p, pb := testPlan(t, testRequest(), planClock)
	r, rb := testReceipt(p, pb)
	r.Items[1].Outcome = "failed"
	r.Items[1].ReasonCode = "install_failed"
	rb, _ = json.Marshal(r)
	o := testObservation(p)
	o.AssetID = "other-host"
	ob, _ := json.Marshal(o)
	got := Evaluate(p, pb, r, rb, &o, ob, planClock.Add(72*time.Hour))
	if got.Receipt.Status != "partial" || got.Receipt.Outcome != "partial" || got.Verification.Status != "unknown" || got.Receipt.Items[1].Outcome != "failed" {
		t.Fatalf("partial item evidence lost: %+v", got)
	}
	r.Items[0].Outcome = "failed"
	rb, _ = json.Marshal(r)
	got = Evaluate(p, pb, r, rb, nil, nil, planClock.Add(72*time.Hour))
	if got.Receipt.Outcome != "failed" || got.Verification.Status != "failed" {
		t.Fatalf("all-failed result was flattened: %+v", got)
	}
}
func TestStrictContractRejectsUnknownDuplicateAndBadDigest(t *testing.T) {
	for _, raw := range []string{`{"schema":"change-plan-request/v1alpha1","schema":"x"}`, `{"schema":"change-plan-request/v1alpha1","private":"value"}`} {
		if e := decode([]byte(raw), &PlanRequest{}); e == nil {
			t.Fatalf("accepted malformed JSON %s", raw)
		}
	}
	r := testRequest()
	r.PolicySHA256 = "bad"
	if validateRequest(r) == nil {
		t.Fatal("invalid digest accepted")
	}
	r = testRequest()
	r.RecoveryRoute = "/private/change/path"
	if validateRequest(r) == nil {
		t.Fatal("private path accepted as display text")
	}
}
func has(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func TestReceiptRequiresExplicitRestartFlag(t *testing.T) {
	p, pb := testPlan(t, testRequest(), planClock)
	_, valid := testReceipt(p, pb)
	for _, tc := range []struct {
		name, replacement string
		ok                bool
	}{
		{"missing", "", false},
		{"null", `,"restart_pending":null`, false},
		{"false", `,"restart_pending":false`, true},
		{"true", `,"restart_pending":true`, true},
		{"wrong case", `,"Restart_Pending":false`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := t.TempDir() + "/receipt.json"
			raw := strings.Replace(string(valid), `,"restart_pending":false`, tc.replacement, 1)
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			receipt, _, err := LoadReceipt(path)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected load error: %v", err)
			}
			if tc.ok && receipt.Items[0].RestartPending != (tc.name == "true") {
				t.Fatal("restart flag changed")
			}
		})
	}
}

func TestVerificationTimelineAndRestart(t *testing.T) {
	p, pb := testPlan(t, testRequest(), planClock)
	now := planClock.Add(7 * time.Hour)
	for _, tc := range []struct {
		name, completion, observed, boot, state, status, reason, restart string
		pending                                                          bool
	}{
		{"future receipt", "2026-12-16T08:00:00Z", "", "", "", "requires_new_review", "receipt_completion_in_future", "", false},
		{"at expiry", p.ExpiresAt, "", "", "", "requires_new_review", "plan_expired_or_time_inconsistent", "", false},
		{"future observation", "", "2026-12-16T07:00:01Z", "", "active", "unknown", "observation_in_future", "", false},
		{"future boot", "", "2026-12-16T05:00:00Z", "2026-12-16T05:00:01Z", "active", "unknown", "boot_after_observation", "", false},
		{"no boot", "", "2026-12-16T05:00:00Z", "", "unknown", "pending_restart", "restart_pending", "pending", true},
		{"earlier boot", "", "2026-12-16T05:00:00Z", "2026-12-16T01:00:00Z", "unknown", "pending_restart", "restart_pending", "pending", true},
		{"later boot", "", "2026-12-16T05:00:00Z", "2026-12-16T04:00:00Z", "unknown", "restart_observed_protection_unverified", "active_component_not_observed", "observed", true},
		{"active pending restart", "", "2026-12-16T07:00:00Z", "", "active", "verified", "active_target_revision_observed", "pending", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := testReceipt(p, pb)
			if tc.completion != "" {
				r.CompletedAt = tc.completion
			}
			r.Items[0].RestartPending = tc.pending
			rb, _ := json.Marshal(r)
			var o *Observation
			var ob []byte
			if tc.observed != "" {
				claim := testObservation(p)
				claim.ObservedAt, claim.BootTime, claim.ComponentState = tc.observed, tc.boot, tc.state
				o = &claim
				ob, _ = json.Marshal(o)
			}
			evaluatedAt := now
			if tc.name == "at expiry" {
				evaluatedAt = planClock.Add(48 * time.Hour)
			}
			v := Evaluate(p, pb, r, rb, o, ob, evaluatedAt).Verification
			if v.Status != tc.status || v.ReasonCode != tc.reason || v.RestartStatus != tc.restart {
				t.Fatalf("unexpected verification: %+v", v)
			}
		})
	}
}

func TestBlockedPlanRequiresExplicitActionable(t *testing.T) {
	r := testRequest()
	r.Applicability = "unknown"
	_, raw := testPlan(t, r, planClock)
	for _, flag := range []string{"", `"actionable": null,`, `"Actionable": false,`} {
		edited := strings.Replace(string(raw), `"actionable": false,`, flag, 1)
		if _, err := ParsePlan([]byte(edited)); err == nil {
			t.Fatalf("accepted invalid actionable field %q", flag)
		}
	}
}
