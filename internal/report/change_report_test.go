package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/change"
	appversion "github.com/SecuritahGuy/caselantern/internal/version"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func TestChangeWorkflowReportMatchesPublishedSchema(t *testing.T) {
	req := change.PlanRequest{Schema: "change-plan-request/v1alpha1", CaseID: "case-schema", Asset: change.AssetIdentity{Status: "confirmed", ID: "host-schema"}, ComponentID: "iis-component", AdvisoryID: "ADV-schema", FactsAsOf: "2026-12-15T22:00:00Z", Applicability: "applicable", PolicySHA256: strings.Repeat("a", 64), ContentSHA256: strings.Repeat("b", 64), EvidenceSHA256: strings.Repeat("c", 64), PackageID: "iis-package", CurrentRevision: "1.0.0", TargetRevision: "1.1.0", IntendedOutcome: "target revision active", Blockers: []string{}, ResponsibleTeam: "windows-operations", RecoveryRoute: "recovery-ticket", AcceptanceChecks: []string{"package-version"}, ExpiresAt: "2026-12-18T00:00:00Z", MaxFactAgeHours: 72}
	p, err := change.CreatePlan(req, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	r := Report{Schema: "advisory-report/v1alpha1", EngineVersion: appversion.Current, SourceKind: "change_verification", SourceSchema: "verification-observation/v1alpha1", InputSHA256: strings.Repeat("d", 64), Coverage: "unavailable", Incident: "review_required", UniqueRecords: 1, Findings: []Finding{{ID: "finding-000001", Family: "iis", Kind: "behavioral_lead", Classifications: []string{"behavioral_lead"}, IdentityStrength: "weak", References: []Reference{{Pointer: "/findings/0", Alias: "ref-1"}}}}, Sources: []CoverageSource{{Source: "change_management", Status: "read_as_reported", Counts: map[string]int{"items": 1}}}, Catalog: map[string]string{}, Applicability: "unknown", Change: "unknown", Restart: "unknown", Verification: "verified", ChangePlan: &p, ChangeReceipt: &change.ReceiptSummary{ReceiptID: "receipt-1", ReceiptSHA256: strings.Repeat("e", 64), PlanSHA256: strings.Repeat("f", 64), Linkage: "linked", Status: "accepted", Outcome: "completed", Items: []change.ReceiptItem{{Check: "package-version", Outcome: "succeeded"}}}, VerificationDetails: &change.VerificationSummary{Status: "verified", ReasonCode: "active_target_revision_observed", ObservationSHA256: strings.Repeat("d", 64), ObservedAt: "2026-12-16T05:00:00Z", ComponentID: req.ComponentID, TargetRevision: req.TargetRevision}}
	out := t.TempDir()
	if err = Write(out, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	sb, err := os.ReadFile("../../docs/advisory-report-v1alpha1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(sb))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(rejectRemoteReportSchema{})
	compiler.AssertFormat()
	uri := "urn:caselantern:schema:workflow-report-test"
	if err = compiler.AddResource(uri, doc); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile(uri)
	if err != nil {
		t.Fatal(err)
	}
	var instance any
	if err = json.Unmarshal(b, &instance); err != nil {
		t.Fatal(err)
	}
	if err = compiled.Validate(instance); err != nil {
		t.Fatalf("workflow report schema: %v", err)
	}
	html, err := os.ReadFile(filepath.Join(out, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Proposed change plan", "External change receipt claim", "Independent verification", "receipt-1", "package-version"} {
		if !bytes.Contains(html, []byte(want)) {
			t.Fatalf("HTML missing %q", want)
		}
	}
}
