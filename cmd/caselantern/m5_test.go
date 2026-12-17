package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/change"
)

func runM5(args []string) int {
	return runAt(args, time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC))
}

func TestM5PlanReceiptAndVerificationCLI(t *testing.T) {
	root := t.TempDir()
	request := change.PlanRequest{Schema: "change-plan-request/v1alpha1", CaseID: "case-m5-01", Asset: change.AssetIdentity{Status: "confirmed", ID: "host-m5-01"}, ComponentID: "iis-site-01", AdvisoryID: "ADV-m5-01", FactsAsOf: "2026-12-15T22:00:00Z", Applicability: "applicable", PolicySHA256: strings.Repeat("a", 64), ContentSHA256: strings.Repeat("b", 64), EvidenceSHA256: strings.Repeat("c", 64), PackageID: "iis-package", CurrentRevision: "1.0.0", TargetRevision: "1.1.0", IntendedOutcome: "target revision installed and active", Blockers: []string{}, ResponsibleTeam: "windows-operations", RecoveryRoute: "approved change ticket", AcceptanceChecks: []string{"package-version", "component-active"}, ExpiresAt: "2026-12-18T00:00:00Z", MaxFactAgeHours: 72}
	request.EvidenceSHA256 = "8b22e4f7521d88be5d9f1e577afc67200e4fc3a9182e7aa9afdf8a491a5d7cbc"
	requestPath := writeJSON(t, root, "request.json", request)
	planPath := filepath.Join(root, "plan.json")
	if code := runM5([]string{"plan", "--input", requestPath, "--created-at", "2026-12-16T00:00:00Z", "--out", planPath}); code != 0 {
		t.Fatalf("plan exit %d", code)
	}
	planBytes, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	var p change.Plan
	if err = json.Unmarshal(planBytes, &p); err != nil || !p.Actionable {
		t.Fatalf("bad plan: %+v %v", p, err)
	}
	receipt := change.Receipt{Schema: "change-receipt/v1alpha1", ReceiptID: "receipt-m5-01", PlanSHA256: change.Hash(planBytes), AssetID: p.Request.Asset.ID, ExternalJobID: "job-m5-01", PackageID: p.Request.PackageID, PackageRevision: p.Request.TargetRevision, CompletedAt: "2026-12-16T02:00:00Z", Provenance: "approved-servicing-system", Items: []change.ReceiptItem{{Check: "package-version", Outcome: "succeeded"}, {Check: "component-active", Outcome: "succeeded"}}}
	receiptPath := writeJSON(t, root, "receipt.json", receipt)
	obs := change.Observation{Schema: "verification-observation/v1alpha1", AssetID: p.Request.Asset.ID, ComponentID: p.Request.ComponentID, ObservedAt: "2026-12-16T05:00:00Z", PackageID: p.Request.PackageID, PackageRevision: p.Request.TargetRevision, ComponentState: "active", BootTime: "2026-12-16T04:00:00Z", EvidenceSHA256: strings.Repeat("d", 64), Source: "fresh-windows-export"}
	obsPath := writeJSON(t, root, "observation.json", obs)
	assessment := "../../reference/iis/full.json"
	receiptOut := filepath.Join(root, "receipt-report")
	args := []string{"receipt", "--plan", planPath, "--input", receiptPath, "--assessment", assessment, "--out", receiptOut}
	if code := runM5(args); code != 0 {
		t.Fatalf("receipt exit %d", code)
	}
	r := readReport(t, receiptOut)
	if r["incident"] != "review_required" || r["verification"] != "pending_verification" {
		t.Fatalf("receipt closed leads or skipped pending verification: %v", r)
	}
	verifyOut := filepath.Join(root, "verify-report")
	args = []string{"verify", "--plan", planPath, "--receipt", receiptPath, "--observation", obsPath, "--assessment", assessment, "--out", verifyOut}
	if code := runM5(args); code != 0 {
		t.Fatalf("verify exit %d", code)
	}
	vr := readReport(t, verifyOut)
	if vr["incident"] != "review_required" || vr["verification"] != "verified" {
		t.Fatalf("component verification changed incident status: %v", vr)
	}
	details := vr["verification_details"].(map[string]any)
	if details["status"] != "verified" || details["target_revision"] != "1.1.0" {
		t.Fatalf("verification detail missing: %v", details)
	}
	dupOut := filepath.Join(root, "verify-report-duplicate")
	args[len(args)-1] = dupOut
	if code := runM5(args); code != 0 {
		t.Fatalf("duplicate verify exit %d", code)
	}
	d := readReport(t, dupOut)
	dReceipt := d["change_receipt"].(map[string]any)
	vReceipt := vr["change_receipt"].(map[string]any)
	if dReceipt["receipt_sha256"] != vReceipt["receipt_sha256"] || len(dReceipt["items"].([]any)) != len(vReceipt["items"].([]any)) {
		t.Fatal("re-import added a second receipt or changed its digest")
	}
	raw, err := os.ReadFile(assessment)
	if err != nil {
		t.Fatal(err)
	}
	whitespace := filepath.Join(root, "whitespace.json")
	if err := os.WriteFile(whitespace, append(raw, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{
		{"receipt", "--plan", planPath, "--input", receiptPath},
		{"verify", "--plan", planPath, "--receipt", receiptPath, "--observation", obsPath},
	} {
		for _, attachment := range []string{"../../reference/iis/empty.json", whitespace} {
			out := filepath.Join(root, "rejected")
			if code := runM5(append(cmd, "--assessment", attachment, "--out", out)); code != 2 {
				t.Fatalf("%s accepted mismatched baseline: %d", cmd[0], code)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("unexpected output: %v", err)
			}
		}
		out := filepath.Join(root, cmd[0]+"-no-baseline")
		if code := runM5(append(cmd, "--out", out)); code != 0 {
			t.Fatalf("%s without attachment: %d", cmd[0], code)
		}
		report := readReport(t, out)
		if report["incident"] != "undetermined" || len(report["findings"].([]any)) != 0 ||
			report["limitations"].([]any)[0] != "prior_findings_not_supplied" {
			t.Fatalf("unexpected absent-baseline report: %v", report)
		}
	}

}

func TestM5ReceiptFromOtherAssetRemainsUnlinked(t *testing.T) {
	root := t.TempDir()
	request := change.PlanRequest{Schema: "change-plan-request/v1alpha1", CaseID: "case-m5-02", Asset: change.AssetIdentity{Status: "confirmed", ID: "host-m5-02"}, ComponentID: "iis-site-02", AdvisoryID: "ADV-m5-02", FactsAsOf: "2026-12-15T22:00:00Z", Applicability: "applicable", PolicySHA256: strings.Repeat("a", 64), ContentSHA256: strings.Repeat("b", 64), EvidenceSHA256: strings.Repeat("c", 64), PackageID: "iis-package", CurrentRevision: "1.0.0", TargetRevision: "1.1.0", IntendedOutcome: "target active", Blockers: []string{}, ResponsibleTeam: "operations", RecoveryRoute: "change record", AcceptanceChecks: []string{"package-version"}, ExpiresAt: "2026-12-18T00:00:00Z", MaxFactAgeHours: 72}
	requestPath := writeJSON(t, root, "request.json", request)
	planPath := filepath.Join(root, "plan.json")
	if c := runM5([]string{"plan", "--input", requestPath, "--created-at", "2026-12-16T00:00:00Z", "--out", planPath}); c != 0 {
		t.Fatal(c)
	}
	pb, _ := os.ReadFile(planPath)
	var p change.Plan
	_ = json.Unmarshal(pb, &p)
	receipt := change.Receipt{Schema: "change-receipt/v1alpha1", ReceiptID: "receipt-m5-02", PlanSHA256: change.Hash(pb), AssetID: "other-host", ExternalJobID: "job-m5-02", PackageID: p.Request.PackageID, PackageRevision: p.Request.TargetRevision, CompletedAt: "2026-12-16T02:00:00Z", Provenance: "service-owner", Items: []change.ReceiptItem{{Check: "package-version", Outcome: "succeeded"}}}
	rp := writeJSON(t, root, "receipt.json", receipt)
	out := filepath.Join(root, "receipt-report")
	if c := runM5([]string{"receipt", "--plan", planPath, "--input", rp, "--out", out}); c != 0 {
		t.Fatal(c)
	}
	r := readReport(t, out)
	summary := r["change_receipt"].(map[string]any)
	if summary["linkage"] != "rejected" || summary["status"] != "rejected" || r["verification"] != "unknown" {
		t.Fatalf("foreign receipt affected target: %v", r)
	}
}

func TestOptionalAssessmentRequiresMatchingDigest(t *testing.T) {
	const path = "../../reference/iis/full.json"
	if _, err := optionalAssessment(path, strings.Repeat("c", 64)); err == nil {
		t.Fatal("unrelated assessment accepted")
	}
	if _, err := optionalAssessment(path, "8b22e4f7521d88be5d9f1e577afc67200e4fc3a9182e7aa9afdf8a491a5d7cbc"); err != nil {
		t.Fatalf("matching assessment rejected: %v", err)
	}
}

func writeJSON(t *testing.T, dir, name string, v any) string {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, name)
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func readReport(t *testing.T, dir string) map[string]any {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(dir, "report.json"))
	if e != nil {
		t.Fatal(e)
	}
	var r map[string]any
	if e = json.Unmarshal(b, &r); e != nil {
		t.Fatal(e)
	}
	return r
}
