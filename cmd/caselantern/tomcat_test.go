package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/SecuritahGuy/caselantern/internal/change"
	"github.com/SecuritahGuy/caselantern/internal/report"
)

func TestTomcatBaselineSurvivesVerification(t *testing.T) {
	const assessment = "../../reference/tomcat/response-integrity.json"
	const digest = "bb8fb2af55124024ff27b4dce75a38bcd37354e525afe7aadeb4fa8c91ba346b"
	raw, err := os.ReadFile(assessment)
	if err != nil || change.Hash(raw) != digest {
		t.Fatal("Tomcat baseline bytes changed")
	}

	root := t.TempDir()
	req := change.PlanRequest{
		Schema: "change-plan-request/v1alpha1", CaseID: "tomcat-case",
		Asset:      change.AssetIdentity{Status: "confirmed", ID: "synthetic-asset"},
		AdvisoryID: "CVE-2026-136989", ComponentID: "synthetic-tomcat", PackageID: "synthetic-package",
		Applicability: "applicable", CurrentRevision: "10.1.62", TargetRevision: "10.1.63",
		FactsAsOf: "2026-12-15T22:00:00Z", ExpiresAt: "2026-12-18T00:00:00Z", MaxFactAgeHours: 72,
		EvidenceSHA256: digest, PolicySHA256: strings.Repeat("a", 64), ContentSHA256: strings.Repeat("b", 64),
		IntendedOutcome: "Check synthetic active revision", Blockers: []string{},
		ResponsibleTeam: "training", RecoveryRoute: "synthetic ticket", AcceptanceChecks: []string{"active-revision"},
	}
	planPath := filepath.Join(root, "plan.json")
	if code := runM5([]string{"plan", "--input", writeJSON(t, root, "request.json", req), "--created-at", "2026-12-16T00:00:00Z", "--out", planPath}); code != 0 {
		t.Fatalf("plan exit %d", code)
	}
	plan, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal("plan output missing")
	}
	receipt := change.Receipt{
		Schema: "change-receipt/v1alpha1", ReceiptID: "synthetic-receipt", PlanSHA256: change.Hash(plan),
		AssetID: req.Asset.ID, ExternalJobID: "synthetic-job", PackageID: req.PackageID, PackageRevision: req.TargetRevision,
		CompletedAt: "2026-12-16T02:00:00Z", Provenance: "synthetic fixture",
		Items: []change.ReceiptItem{{Check: "active-revision", Outcome: "succeeded", RestartPending: false}},
	}
	observation := change.Observation{
		Schema: "verification-observation/v1alpha1", AssetID: req.Asset.ID, ComponentID: req.ComponentID,
		ObservedAt: "2026-12-16T03:00:00Z", PackageID: req.PackageID, PackageRevision: req.TargetRevision,
		ComponentState: "active", EvidenceSHA256: strings.Repeat("e", 64), Source: "synthetic fixture",
	}
	rp := writeJSON(t, root, "receipt.json", receipt)
	op := writeJSON(t, root, "observation.json", observation)
	for _, mode := range []struct {
		name         string
		args         []string
		verification string
	}{
		{"receipt", []string{"receipt", "--plan", planPath, "--input", rp}, "pending_verification"},
		{"verify", []string{"verify", "--plan", planPath, "--receipt", rp, "--observation", op}, "verified"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			out := filepath.Join(root, mode.name+"-attached")
			if code := runM5(append(slices.Clone(mode.args), "--assessment", assessment, "--out", out)); code != 0 {
				t.Fatalf("linked baseline exit %d", code)
			}
			r := readTomcatWorkflow(t, out)
			if r.SourceKind != "tomcat_response_integrity" || r.InputSHA256 != digest || r.Coverage != "partial" ||
				r.Incident != "review_required" || r.UniqueRecords != 2 || len(r.Findings) != 2 ||
				r.Applicability != "unknown" || r.Change != "unknown" || r.Restart != "unknown" ||
				r.Verification != mode.verification || r.VerificationDetails == nil ||
				r.VerificationDetails.ClaimAuthentication != "unauthenticated" {
				t.Fatal("attached evidence changed investigation, posture, or claim authentication")
			}
			for i, want := range [][]string{{"/issued/1", "/received/0"}, {"/issued/7", "/received/5"}} {
				var got []string
				for _, ref := range r.Findings[i].References {
					got = append(got, ref.Pointer)
				}
				if !reflect.DeepEqual(got, want) || r.Findings[i].IdentityStrength != "weak" {
					t.Fatal("original weak pair references missing")
				}
			}
			html, err := os.ReadFile(filepath.Join(out, "report.html"))
			if err != nil {
				t.Fatal("HTML report missing")
			}
			for _, want := range []string{digest, "Provider claims are unauthenticated", "/issued/1", "/received/0", "/issued/7", "/received/5"} {
				if !strings.Contains(string(html), want) {
					t.Fatal("HTML omits baseline or claim provenance")
				}
			}

			t.Run("mismatched-baseline", func(t *testing.T) {
				out := filepath.Join(root, mode.name+"-mismatch")
				other := filepath.Join(root, mode.name+"-whitespace.json")
				if err := os.WriteFile(other, append(slices.Clone(raw), '\n'), 0600); err != nil {
					t.Fatal("could not write valid mismatch control")
				}
				if code := runM5(append(slices.Clone(mode.args), "--assessment", other, "--out", out)); code != 2 {
					t.Fatalf("mismatched baseline exit %d", code)
				}
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatal("mismatched baseline left report output")
				}
			})
			t.Run("missing-baseline", func(t *testing.T) {
				out := filepath.Join(root, mode.name+"-missing")
				if code := runM5(append(slices.Clone(mode.args), "--out", out)); code != 0 {
					t.Fatalf("missing baseline exit %d", code)
				}
				r := readTomcatWorkflow(t, out)
				if r.Incident != "undetermined" || len(r.Findings) != 0 || r.Verification != mode.verification ||
					!slices.Contains(r.Limitations, "prior_findings_not_supplied") {
					t.Fatal("omitted baseline produced investigation claims")
				}
			})
		})
	}
}

func readTomcatWorkflow(t *testing.T, out string) report.Report {
	t.Helper()
	var r report.Report
	raw, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil || json.Unmarshal(raw, &r) != nil {
		t.Fatal("JSON report missing or invalid")
	}
	return r
}

func TestTomcatImportEmptyAndMalformed(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		code      int
	}{
		{"empty", `{"schema":"tomcat-response-integrity/v1alpha1","issued":[],"received":[]}`, 0},
		{"invalid-json", `{"schema":"tomcat-response-integrity/v1alpha1","issued":[`, 2},
		{"null-array", `{"schema":"tomcat-response-integrity/v1alpha1","issued":[],"received":null}`, 2},
		{"unknown-field", `{"schema":"tomcat-response-integrity/v1alpha1","issued":[],"received":[{"PRIVATE_FIELD":"PRIVATE_RESPONSE"}]}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			input, out := filepath.Join(dir, "PRIVATE_INPUT.json"), filepath.Join(dir, "report")
			if err := os.WriteFile(input, []byte(tc.raw), 0600); err != nil {
				t.Fatal("could not write fixture")
			}
			if code := run([]string{"import", "--input", input, "--out", out}); code != tc.code {
				t.Fatalf("import exit %d, expected %d", code, tc.code)
			}
			if tc.code != 0 {
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatal("invalid import left report output")
				}
				return
			}
			r := readTomcatWorkflow(t, out)
			if r.Coverage != "unavailable" || r.Incident != "undetermined" || len(r.Findings) != 0 {
				t.Fatal("empty evidence made a conclusion")
			}
		})
	}
}
