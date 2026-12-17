package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func reviewEvidence(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../reference/evidence/windows-assessment-v1alpha1.json")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err = json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}
func reviewImport(t *testing.T, d map[string]any) (Report, error) {
	t.Helper()
	b, _ := json.Marshal(d)
	p := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	return Import(p)
}
func reviewArr(t *testing.T, d map[string]any, k string) []any {
	t.Helper()
	a, ok := d[k].([]any)
	if !ok {
		t.Fatalf("%s missing", k)
	}
	return a
}
func TestReviewEvidenceIdentityAndCapability(t *testing.T) {
	d := reviewEvidence(t)
	caps := reviewArr(t, d, "capabilities")
	cap2 := map[string]any{"id": "other-check", "label": "IIS request observations", "outcome": "complete", "coverage": map[string]any{"unit": "records", "expected": 1, "observed": 1}, "source_references": []any{"/capabilities/0"}}
	d["capabilities"] = append(caps, cap2)
	f := reviewArr(t, d, "findings")[0].(map[string]any)
	delete(f, "component_id")
	f["capability_id"] = "other-check"
	f["source_scope_id"] = "security-log"
	f["channel"] = "Security"
	r, err := reviewImport(t, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].CapabilityID != "other-check" || r.Findings[0].IdentityStrength != "strong" {
		t.Fatalf("attribution/identity lost: %+v", r.Findings)
	}
	out := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(out, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Write(out, r); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(filepath.Join(out, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "other-check") {
		t.Fatal("HTML omitted finding capability ID")
	}
	delete(f, "source_scope_id")
	delete(f, "record_id")
	delete(f, "event_id")
	delete(f, "event_time_utc")
	r, err = reviewImport(t, d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Findings[0].IdentityStrength != "weak" {
		t.Fatalf("incomplete identity marked strong: %+v", r.Findings[0])
	}
	if !contains(r.Limitations, "record_identity_incomplete") {
		t.Fatalf("missing identity limitation: %v", r.Limitations)
	}
}
func TestReviewEvidenceDuplicateAndCoverage(t *testing.T) {
	d := reviewEvidence(t)
	f := reviewArr(t, d, "findings")[0].(map[string]any)
	f["source_scope_id"] = "iis-events"
	f["channel"] = "IIS"
	f["source_references"] = []any{"/findings/0", "/findings/0"}
	clone := map[string]any{}
	b, _ := json.Marshal(f)
	_ = json.Unmarshal(b, &clone)
	clone["source_references"] = []any{"/findings/0"}
	clone["kind"] = "indicator_match"
	clone["event_id"] = "42"
	clone["event_time_utc"] = "2026-12-16T01:43:19Z"
	clone["component_id"] = "iis-site-secondary"
	components := reviewArr(t, d, "components")
	d["components"] = append(components, map[string]any{"id": "iis-site-secondary", "label": "Secondary IIS site", "capability_id": "iis-events", "source_references": []any{"/components/0"}})
	d["findings"] = append(reviewArr(t, d, "findings"), clone)
	r, err := reviewImport(t, d)
	if err != nil {
		t.Fatal(err)
	}
	if r.UniqueRecords != 1 || len(r.Findings[0].Classifications) != 2 || len(r.Findings[0].References) != 1 {
		t.Fatalf("bad reconciliation: %+v", r.Findings)
	}
	if r.Sources[0].Counts["findings"] != 1 {
		t.Fatalf("duplicate inflated per-capability count: %+v", r.Sources[0])
	}
	if r.Findings[0].EventTime != "" || len(r.Findings[0].EventTimeClaims) != 2 || r.Findings[0].EventIDText != "" || len(r.Findings[0].EventIDTextClaims) != 2 || r.Findings[0].ComponentID != "" || len(r.Findings[0].ComponentIDClaims) != 2 || !contains(r.Findings[0].Warnings, "source_disagreement") {
		t.Fatalf("conflicting claims were not retained: %+v", r.Findings[0])
	}
	// A distinct source scope cannot collapse into the same record.
	different := reviewEvidence(t)
	first := reviewArr(t, different, "findings")[0].(map[string]any)
	first["source_scope_id"] = "scope-a"
	first["channel"] = "IIS"
	copyFinding := map[string]any{}
	raw, _ := json.Marshal(first)
	_ = json.Unmarshal(raw, &copyFinding)
	copyFinding["source_scope_id"] = "scope-b"
	copyFinding["source_references"] = []any{"/findings/0"}
	different["findings"] = append(reviewArr(t, different, "findings"), copyFinding)
	separate, err := reviewImport(t, different)
	if err != nil {
		t.Fatal(err)
	}
	if separate.UniqueRecords != 2 {
		t.Fatalf("different scopes merged: %+v", separate.Findings)
	}
	caps := reviewArr(t, d, "capabilities")
	caps[0].(map[string]any)["outcome"] = "partial"
	caps[0].(map[string]any)["reason_code"] = "incomplete_coverage"
	caps[0].(map[string]any)["coverage"].(map[string]any)["observed"] = 1
	if _, err = reviewImport(t, d); err != nil {
		t.Fatalf("valid partial coverage rejected: %v", err)
	}
	caps[0].(map[string]any)["coverage"].(map[string]any)["observed"] = 0
	if _, err = reviewImport(t, d); err == nil || SafeImportError(err) != "evidence_findings_exceed_coverage" {
		t.Fatalf("wanted safe zero coverage error, got %v", err)
	}
}
func TestReviewEvidenceRejectsUnsafeIdentifiers(t *testing.T) {
	for _, value := range []string{"../secret", "1\n2", "PRIVATE_EVIDENCE_MARKER", "18446744073709551616"} {
		d := reviewEvidence(t)
		f := reviewArr(t, d, "findings")[0].(map[string]any)
		f["event_id"] = value
		if _, err := reviewImport(t, d); err == nil || SafeImportError(err) != "evidence_schema_invalid" && SafeImportError(err) != "evidence_identifier_invalid" {
			t.Fatalf("%q accepted: %v", value, err)
		}
	}
}

func TestReviewArchitectureLimitedOutcomeIsDistinct(t *testing.T) {
	d := reviewEvidence(t)
	capability := reviewArr(t, d, "capabilities")[0].(map[string]any)
	capability["outcome"] = "architecture_limited"
	capability["reason_code"] = "architecture_limited"
	capability["coverage"].(map[string]any)["observed"] = 0
	delete(d, "findings")
	d["findings"] = []any{}
	r, err := reviewImport(t, d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Sources[0].Outcome != "architecture_limited" || r.Sources[0].Status != "unavailable" {
		t.Fatalf("architecture limitation collapsed: %+v", r.Sources[0])
	}
}

func TestConfigurationObservationDoesNotTriggerIncident(t *testing.T) {
	doc := reviewEvidence(t)
	finding := reviewArr(t, doc, "findings")[0].(map[string]any)
	finding["kind"] = "configuration_observation"
	finding["label"] = "World Wide Web Publishing Service state: Running"
	r, err := reviewImport(t, doc)
	if err != nil {
		t.Fatal(err)
	}
	if r.Incident != "undetermined" || len(r.Findings) != 1 ||
		r.Findings[0].Kind != "configuration_observation" {
		t.Fatalf("configuration observation changed incident status: %s (%+v)", r.Incident, r.Findings)
	}
}
