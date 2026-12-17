package change

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxDocument = 1 << 20

var safeID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var shaID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ErrInvalid = errors.New("change document invalid")
var ErrIO = errors.New("change document I/O failure")

type AssetIdentity struct {
	Status string `json:"status"`
	ID     string `json:"id,omitempty"`
}
type PlanRequest struct {
	Schema           string        `json:"schema"`
	CaseID           string        `json:"case_id"`
	Asset            AssetIdentity `json:"asset"`
	ComponentID      string        `json:"component_id"`
	AdvisoryID       string        `json:"advisory_id"`
	FactsAsOf        string        `json:"facts_as_of"`
	Applicability    string        `json:"applicability"`
	PolicySHA256     string        `json:"policy_sha256"`
	ContentSHA256    string        `json:"content_sha256"`
	EvidenceSHA256   string        `json:"evidence_sha256"`
	PackageID        string        `json:"package_id"`
	CurrentRevision  string        `json:"current_revision"`
	TargetRevision   string        `json:"target_revision"`
	IntendedOutcome  string        `json:"intended_outcome"`
	Blockers         []string      `json:"blockers"`
	ResponsibleTeam  string        `json:"responsible_team"`
	RecoveryRoute    string        `json:"recovery_route"`
	AcceptanceChecks []string      `json:"acceptance_checks"`
	ExpiresAt        string        `json:"expires_at"`
	MaxFactAgeHours  int           `json:"max_fact_age_hours"`
}
type Plan struct {
	Schema     string      `json:"schema"`
	PlanID     string      `json:"plan_id"`
	Status     string      `json:"status"`
	CreatedAt  string      `json:"created_at"`
	ExpiresAt  string      `json:"expires_at"`
	Request    PlanRequest `json:"request"`
	Actionable bool        `json:"actionable"`
	Blockers   []string    `json:"blockers"`
}

func (p *Plan) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return ErrInvalid
	}
	switch string(fields["actionable"]) {
	case "true", "false":
	default:
		return ErrInvalid
	}
	for name := range fields {
		switch name {
		case "schema", "plan_id", "status", "created_at", "expires_at", "request", "actionable", "blockers":
		default:
			return ErrInvalid
		}
	}
	type wire Plan
	return decode(raw, (*wire)(p))
}

type ReceiptItem struct {
	Check          string `json:"check"`
	Outcome        string `json:"outcome"`
	RestartPending bool   `json:"restart_pending"`
	ReasonCode     string `json:"reason_code,omitempty"`
}

func (item *ReceiptItem) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return ErrInvalid
	}
	for name := range fields {
		switch name {
		case "check", "outcome", "reason_code", "restart_pending":
		default:
			return ErrInvalid
		}
	}
	switch string(fields["restart_pending"]) {
	case "false", "true":
	default:
		return ErrInvalid
	}
	type wire ReceiptItem
	return decode(raw, (*wire)(item))
}

type Receipt struct {
	Schema          string        `json:"schema"`
	ReceiptID       string        `json:"receipt_id"`
	PlanSHA256      string        `json:"plan_sha256"`
	AssetID         string        `json:"asset_id"`
	ExternalJobID   string        `json:"external_job_id"`
	PackageID       string        `json:"package_id"`
	PackageRevision string        `json:"package_revision"`
	CompletedAt     string        `json:"completed_at"`
	Provenance      string        `json:"provenance"`
	Items           []ReceiptItem `json:"items"`
}
type Observation struct {
	Schema          string `json:"schema"`
	AssetID         string `json:"asset_id"`
	ComponentID     string `json:"component_id"`
	ObservedAt      string `json:"observed_at"`
	PackageID       string `json:"package_id"`
	PackageRevision string `json:"package_revision"`
	ComponentState  string `json:"component_state"`
	BootTime        string `json:"boot_time,omitempty"`
	EvidenceSHA256  string `json:"evidence_sha256"`
	Source          string `json:"source"`
}
type ReceiptSummary struct {
	ReceiptID     string        `json:"receipt_id,omitempty"`
	ReceiptSHA256 string        `json:"receipt_sha256,omitempty"`
	PlanSHA256    string        `json:"plan_sha256,omitempty"`
	Linkage       string        `json:"linkage"`
	Status        string        `json:"status"`
	Outcome       string        `json:"outcome"`
	ReasonCode    string        `json:"reason_code,omitempty"`
	ExternalJobID string        `json:"external_job_id,omitempty"`
	CompletedAt   string        `json:"completed_at,omitempty"`
	Items         []ReceiptItem `json:"items"`
}
type VerificationSummary struct {
	EvaluatedAt            string `json:"evaluated_at,omitempty"`
	EvaluatedPlanSHA256    string `json:"evaluated_plan_sha256,omitempty"`
	ClaimAuthentication    string `json:"claim_authentication,omitempty"`
	ReportedEvidenceSHA256 string `json:"reported_evidence_sha256,omitempty"`
	RestartStatus          string `json:"restart_status,omitempty"`
	Status                 string `json:"status"`
	ReasonCode             string `json:"reason_code,omitempty"`
	ObservationSHA256      string `json:"observation_sha256,omitempty"`
	ObservedAt             string `json:"observed_at,omitempty"`
	BootTime               string `json:"boot_time,omitempty"`
	ComponentID            string `json:"component_id,omitempty"`
	TargetRevision         string `json:"target_revision,omitempty"`
	ChangedSincePlanning   bool   `json:"changed_since_planning,omitempty"`
}

type Result struct {
	Plan         Plan
	Receipt      ReceiptSummary
	Verification VerificationSummary
}

func Read(path string, dst any) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIO, err)
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return nil, ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIO, err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIO, err)
	}
	if len(raw) == 0 || len(raw) > maxDocument || !utf8.Valid(raw) || hasDuplicateKeys(raw) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(dst); err != nil {
		return nil, ErrInvalid
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, ErrInvalid
	}
	return raw, nil
}

func hasDuplicateKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 64 {
			return ErrInvalid
		}
		tok, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				key, ok := k.(string)
				if !ok || seen[key] {
					return ErrInvalid
				}
				seen[key] = true
				if err = value(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case '[':
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		default:
			return ErrInvalid
		}
	}
	if err := value(0); err != nil {
		return true
	}
	_, err := d.Token()
	return err != io.EOF
}

func ParsePlan(raw []byte) (Plan, error) {
	var p Plan
	if decode(raw, &p) != nil || p.Schema != "change-plan/v1alpha1" || p.PlanID == "" || validatePlan(p) != nil {
		return Plan{}, ErrInvalid
	}
	return p, nil
}
func LoadPlan(path string) (Plan, []byte, error) {
	var p Plan
	raw, err := Read(path, &p)
	if err != nil {
		return Plan{}, nil, err
	}
	if p.Schema != "change-plan/v1alpha1" || validatePlan(p) != nil {
		return Plan{}, nil, ErrInvalid
	}
	return p, raw, nil
}
func LoadReceipt(path string) (Receipt, []byte, error) {
	var r Receipt
	raw, err := Read(path, &r)
	if err != nil {
		return Receipt{}, nil, err
	}
	if validateReceipt(r) != nil {
		return Receipt{}, nil, ErrInvalid
	}
	return r, raw, nil
}
func LoadObservation(path string) (Observation, []byte, error) {
	var o Observation
	raw, err := Read(path, &o)
	if err != nil {
		return Observation{}, nil, err
	}
	if validateObservation(o) != nil {
		return Observation{}, nil, ErrInvalid
	}
	return o, raw, nil
}
func decode(raw []byte, dst any) error {
	if len(raw) == 0 || len(raw) > maxDocument || !utf8.Valid(raw) || hasDuplicateKeys(raw) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}
func LoadRequest(path string) (PlanRequest, []byte, error) {
	var r PlanRequest
	raw, err := Read(path, &r)
	if err != nil {
		return PlanRequest{}, nil, err
	}
	if validateRequest(r) != nil {
		return PlanRequest{}, nil, ErrInvalid
	}
	return r, raw, nil
}

func CreatePlan(r PlanRequest, now time.Time) (Plan, error) {
	if validateRequest(r) != nil {
		return Plan{}, ErrInvalid
	}
	now = now.UTC()
	blockers := planBlockers(r, now)
	idBytes, _ := json.Marshal(r)
	id := sha256.Sum256(idBytes)
	status := "requested"
	if len(blockers) > 0 {
		status = "blocked"
	}
	p := Plan{Schema: "change-plan/v1alpha1", PlanID: hex.EncodeToString(id[:]), Status: status, CreatedAt: now.Format(time.RFC3339Nano), ExpiresAt: r.ExpiresAt, Request: r, Actionable: len(blockers) == 0, Blockers: blockers}
	return p, nil
}
func planBlockers(r PlanRequest, now time.Time) []string {
	blockers := append([]string{}, r.Blockers...)
	facts, _ := time.Parse(time.RFC3339Nano, r.FactsAsOf)
	expiry, _ := time.Parse(time.RFC3339Nano, r.ExpiresAt)
	if facts.After(now) {
		blockers = append(blockers, "facts_from_future")
	}
	if now.Sub(facts) > time.Duration(r.MaxFactAgeHours)*time.Hour {
		blockers = append(blockers, "facts_stale")
	}
	if !expiry.After(now) {
		blockers = append(blockers, "plan_expired")
	}
	if r.Asset.Status != "confirmed" {
		blockers = append(blockers, "asset_identity_missing")
	}
	if r.Applicability != "applicable" {
		blockers = append(blockers, "applicability_not_confirmed")
	}
	if r.TargetRevision == r.CurrentRevision {
		blockers = append(blockers, "target_already_current")
	}
	blockers = unique(blockers)
	sort.Strings(blockers)
	return blockers
}
func Evaluate(p Plan, planBytes []byte, r Receipt, receiptBytes []byte, o *Observation, observationBytes []byte, now time.Time) Result {
	planDigest := digest(planBytes)
	rec := ReceiptSummary{ReceiptID: r.ReceiptID, ReceiptSHA256: digest(receiptBytes), PlanSHA256: r.PlanSHA256, Linkage: "linked", Status: "accepted", Outcome: "unknown", CompletedAt: r.CompletedAt, ExternalJobID: r.ExternalJobID, Items: append([]ReceiptItem{}, r.Items...)}
	vr := VerificationSummary{Status: "unknown", ReasonCode: "fresh_evidence_missing", EvaluatedAt: now.UTC().Format(time.RFC3339Nano), EvaluatedPlanSHA256: planDigest, ClaimAuthentication: "unauthenticated"}
	if o != nil {
		vr.ObservationSHA256 = digest(observationBytes)
		vr.ObservedAt = o.ObservedAt
		vr.ReportedEvidenceSHA256 = o.EvidenceSHA256
	}
	planDate, _ := time.Parse(time.RFC3339Nano, p.CreatedAt)
	expiry, _ := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	done, _ := time.Parse(time.RFC3339Nano, r.CompletedAt)
	switch {
	case r.PlanSHA256 != planDigest:
		rec.Linkage = "rejected"
		rec.Status = "rejected"
		rec.ReasonCode = "receipt_plan_mismatch"
		vr.ReasonCode = "receipt_not_linked"
	case r.AssetID != p.Request.Asset.ID:
		rec.Linkage = "rejected"
		rec.Status = "rejected"
		rec.ReasonCode = "receipt_target_mismatch"
		vr.ReasonCode = "receipt_not_linked"
	case r.PackageID != p.Request.PackageID || r.PackageRevision != p.Request.TargetRevision:
		rec.Status = "requires_new_review"
		rec.ReasonCode = "receipt_package_mismatch"
		vr.Status = "requires_new_review"
		vr.ReasonCode = "receipt_package_mismatch"
		vr.ChangedSincePlanning = r.PackageRevision != p.Request.CurrentRevision
	case done.After(now):
		rec.Status = "requires_new_review"
		rec.ReasonCode = "receipt_completion_in_future"
		vr.Status = "requires_new_review"
		vr.ReasonCode = rec.ReasonCode
	case !done.Before(expiry) || done.Before(planDate):
		rec.Status = "requires_new_review"
		rec.ReasonCode = "plan_expired_or_time_inconsistent"
		vr.Status = "requires_new_review"
		vr.ReasonCode = rec.ReasonCode
	case !sameIDs(p.Request.AcceptanceChecks, receiptChecks(r.Items)):
		rec.Status = "requires_new_review"
		rec.ReasonCode = "receipt_checks_mismatch"
		vr.Status = "requires_new_review"
		vr.ReasonCode = rec.ReasonCode
	case !p.Actionable:
		rec.Status = "requires_new_review"
		rec.ReasonCode = "plan_not_actionable"
		vr.Status = "requires_new_review"
		vr.ReasonCode = rec.ReasonCode
	default:
	}
	if rec.Linkage == "rejected" {
		rec.Items = []ReceiptItem{}
		return Result{Plan: p, Receipt: rec, Verification: vr}
	}
	if rec.Status == "requires_new_review" {
		return Result{Plan: p, Receipt: rec, Verification: vr}
	}
	failed, pending := false, false
	failedCount := 0
	for _, item := range r.Items {
		if item.Outcome != "succeeded" {
			failed = true
		}
		if item.Outcome == "failed" {
			failedCount++
		}
		if item.RestartPending {
			pending = true
		}
	}
	if pending {
		vr.RestartStatus = "pending"
	}
	switch {
	case failed:
		if failedCount == len(r.Items) {
			rec.Outcome = "failed"
			vr.Status = "failed"
			vr.ReasonCode = "receipt_items_failed"
		} else {
			rec.Outcome = "partial"
			rec.Status = "partial"
			vr.Status = "partial"
			vr.ReasonCode = "receipt_items_incomplete"
		}
	case pending:
		rec.Outcome = "pending_restart"
		rec.Status = "pending_restart"
		vr.Status = "pending_restart"
		vr.ReasonCode = "restart_pending"
	}
	if !failed && !pending {
		rec.Outcome = "completed"
	}
	if o != nil {
		vr.BootTime = o.BootTime
		vr.ComponentID = o.ComponentID
		vr.TargetRevision = p.Request.TargetRevision
		od, _ := time.Parse(time.RFC3339Nano, o.ObservedAt)
		boot, _ := time.Parse(time.RFC3339Nano, o.BootTime)
		switch {
		case o.AssetID != p.Request.Asset.ID:
			vr.Status = "unknown"
			vr.ReasonCode = "observation_target_mismatch"
		case o.ComponentID != p.Request.ComponentID:
			vr.Status = "unknown"
			vr.ReasonCode = "observation_component_mismatch"
		case o.PackageID != p.Request.PackageID || o.PackageRevision != p.Request.TargetRevision:
			vr.Status = "requires_new_review"
			vr.ReasonCode = "observation_package_mismatch"
			vr.ChangedSincePlanning = o.PackageRevision != p.Request.CurrentRevision
		case od.After(now):
			vr.Status = "unknown"
			vr.ReasonCode = "observation_in_future"
		case boot.After(od):
			vr.Status = "unknown"
			vr.ReasonCode = "boot_after_observation"
		case !od.After(done):
			vr.Status = "unknown"
			vr.ReasonCode = "observation_not_fresh"
		case failed:
			if failedCount == len(r.Items) {
				vr.Status = "failed"
				vr.ReasonCode = "receipt_items_failed"
			} else {
				vr.Status = "partial"
				vr.ReasonCode = "receipt_items_incomplete"
			}
		case o.ComponentState == "active":
			if boot.After(done) {
				vr.RestartStatus = "observed"
			}
			vr.Status = "verified"
			vr.ReasonCode = "active_target_revision_observed"
		case boot.After(done):
			vr.RestartStatus = "observed"
			vr.Status = "restart_observed_protection_unverified"
			vr.ReasonCode = "active_component_not_observed"
		case pending:
			vr.Status = "pending_restart"
			vr.ReasonCode = "restart_pending"
		default:
			vr.Status = "pending_verification"
			vr.ReasonCode = "active_component_not_observed"
		}
	} else if !failed && !pending {
		vr.Status = "pending_verification"
		vr.ReasonCode = "fresh_evidence_missing"
	}
	return Result{Plan: p, Receipt: rec, Verification: vr}
}

func validateRequest(r PlanRequest) error {
	if r.Schema != "change-plan-request/v1alpha1" || !id(r.CaseID) || !id(r.ComponentID) || !id(r.AdvisoryID) || !id(r.PackageID) || !id(r.CurrentRevision) || !id(r.TargetRevision) || !safe(r.IntendedOutcome, 256) || !safe(r.ResponsibleTeam, 256) || !safe(r.RecoveryRoute, 512) || len(r.AcceptanceChecks) == 0 || len(r.AcceptanceChecks) > 64 || r.MaxFactAgeHours < 1 || r.MaxFactAgeHours > 8760 {
		return ErrInvalid
	}
	if (r.Asset.Status != "confirmed" && r.Asset.Status != "missing") || (r.Asset.Status == "confirmed" && !id(r.Asset.ID)) || (r.Asset.Status == "missing" && r.Asset.ID != "") {
		return ErrInvalid
	}
	if r.Applicability != "applicable" && r.Applicability != "not_applicable" && r.Applicability != "unknown" {
		return ErrInvalid
	}
	for _, d := range []string{r.PolicySHA256, r.ContentSHA256, r.EvidenceSHA256} {
		if !shaID.MatchString(d) {
			return ErrInvalid
		}
	}
	if _, err := time.Parse(time.RFC3339Nano, r.FactsAsOf); err != nil {
		return ErrInvalid
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ExpiresAt); err != nil {
		return ErrInvalid
	}
	if r.Blockers == nil || len(r.Blockers) > 64 {
		return ErrInvalid
	}
	for _, x := range r.Blockers {
		if !safe(x, 256) {
			return ErrInvalid
		}
	}
	seenChecks := map[string]bool{}
	for _, x := range r.AcceptanceChecks {
		if !id(x) || seenChecks[x] {
			return ErrInvalid
		}
		seenChecks[x] = true
		if !safe(x, 256) {
			return ErrInvalid
		}
	}
	return nil
}
func validatePlan(p Plan) error {
	if p.Schema != "change-plan/v1alpha1" || p.Request.Schema != "change-plan-request/v1alpha1" || validateRequest(p.Request) != nil {
		return ErrInvalid
	}
	created, err := time.Parse(time.RFC3339Nano, p.CreatedAt)
	if err != nil {
		return ErrInvalid
	}
	expiry, err := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	if err != nil {
		return ErrInvalid
	}
	requestExpiry, _ := time.Parse(time.RFC3339Nano, p.Request.ExpiresAt)
	if !expiry.Equal(requestExpiry) {
		return ErrInvalid
	}
	idBytes, _ := json.Marshal(p.Request)
	sum := sha256.Sum256(idBytes)
	if p.PlanID != hex.EncodeToString(sum[:]) {
		return ErrInvalid
	}
	blockers := planBlockers(p.Request, created)
	wantStatus := "requested"
	if len(blockers) > 0 {
		wantStatus = "blocked"
	}
	if p.Blockers == nil || len(blockers) != len(p.Blockers) || p.Actionable != (len(blockers) == 0) || p.Status != wantStatus {
		return ErrInvalid
	}
	for i := range blockers {
		if blockers[i] != p.Blockers[i] {
			return ErrInvalid
		}
	}
	return nil
}
func receiptChecks(items []ReceiptItem) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Check)
	}
	return out
}
func sameIDs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string{}, a...)
	y := append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}
func validateReceipt(r Receipt) error {
	if r.Schema != "change-receipt/v1alpha1" || !id(r.ReceiptID) || !shaID.MatchString(r.PlanSHA256) || !id(r.AssetID) || !id(r.ExternalJobID) || !id(r.PackageID) || !id(r.PackageRevision) || !safe(r.Provenance, 256) || len(r.Items) == 0 || len(r.Items) > 64 {
		return ErrInvalid
	}
	if _, e := time.Parse(time.RFC3339Nano, r.CompletedAt); e != nil {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, i := range r.Items {
		if !id(i.Check) || seen[i.Check] || i.Outcome != "succeeded" && i.Outcome != "failed" && i.Outcome != "partial" {
			return ErrInvalid
		}
		seen[i.Check] = true
		if i.ReasonCode != "" && !id(i.ReasonCode) {
			return ErrInvalid
		}
	}
	return nil
}
func validateObservation(o Observation) error {
	if o.Schema != "verification-observation/v1alpha1" || !id(o.AssetID) || !id(o.ComponentID) || !id(o.PackageID) || !id(o.PackageRevision) || !shaID.MatchString(o.EvidenceSHA256) || !safe(o.Source, 128) {
		return ErrInvalid
	}
	if _, e := time.Parse(time.RFC3339Nano, o.ObservedAt); e != nil {
		return ErrInvalid
	}
	if o.BootTime != "" {
		if _, e := time.Parse(time.RFC3339Nano, o.BootTime); e != nil {
			return ErrInvalid
		}
	}
	if o.ComponentState != "active" && o.ComponentState != "inactive" && o.ComponentState != "unknown" {
		return ErrInvalid
	}
	return nil
}
func id(s string) bool { return safeID.MatchString(s) }
func safe(s string, max int) bool {
	if strings.TrimSpace(s) == "" || len(s) > max || !utf8.ValidString(s) || strings.ContainsAny(s, `/\\`) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func Hash(b []byte) string   { return digest(b) }
func unique(in []string) []string {
	m := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	return out
}
