package report

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	appversion "github.com/SecuritahGuy/caselantern/internal/version"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed windows-evidence-v1alpha1.schema.json
var windowsEvidenceSchema []byte

const windowsEvidenceSchemaURI = "urn:caselantern:schema:windows-evidence:v1alpha1"

type safeImportError struct{ code string }

func (e safeImportError) Error() string { return e.code }

func SafeImportError(err error) string {
	var safe safeImportError
	if errors.As(err, &safe) {
		return safe.code
	}
	return "invalid_or_unsupported_input"
}

func safeEvidenceError(code string) error { return safeImportError{code: code} }

type evidenceDoc struct {
	Schema         string               `json:"schema"`
	Provider       evidenceProvider     `json:"provider"`
	Origin         evidenceOrigin       `json:"origin"`
	CollectionTime evidenceTimeClaim    `json:"collection_time"`
	AnalysisTime   evidenceTimeClaim    `json:"analysis_time"`
	Capabilities   []evidenceCapability `json:"capabilities"`
	Components     []evidenceComponent  `json:"components"`
	Findings       []evidenceFinding    `json:"findings"`
	PrivateNotes   string               `json:"private_notes"`
}

type evidenceProvider struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

type evidenceOrigin struct {
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	ArchiveID string `json:"archive_id"`
}

type evidenceTimeClaim struct {
	Status  string `json:"status"`
	TimeUTC string `json:"time_utc"`
}

type evidenceCapability struct {
	ID               string           `json:"id"`
	Label            string           `json:"label"`
	Outcome          string           `json:"outcome"`
	ReasonCode       string           `json:"reason_code"`
	Coverage         evidenceCoverage `json:"coverage"`
	SourceReferences []string         `json:"source_references"`
}

type evidenceCoverage struct {
	Unit     string `json:"unit"`
	Expected int    `json:"expected"`
	Observed int    `json:"observed"`
}

type evidenceComponent struct {
	ID               string   `json:"id"`
	Label            string   `json:"label"`
	CapabilityID     string   `json:"capability_id"`
	SourceReferences []string `json:"source_references"`
}

type evidenceFinding struct {
	CapabilityID     string   `json:"capability_id"`
	ComponentID      string   `json:"component_id"`
	SourceScopeID    string   `json:"source_scope_id"`
	ArchiveID        string   `json:"archive_id"`
	Channel          string   `json:"channel"`
	Kind             string   `json:"kind"`
	Label            string   `json:"label"`
	EventTimeUTC     *string  `json:"event_time_utc"`
	EventID          *string  `json:"event_id"`
	RecordID         *string  `json:"record_id"`
	SourceReferences []string `json:"source_references"`
}

var (
	evidenceSchemaOnce sync.Once
	evidenceSchema     *jsonschema.Schema
	evidenceSchemaErr  error
)

type evidenceSchemaLoader struct{}

func (evidenceSchemaLoader) Load(string) (any, error) {
	return nil, errors.New("external schema loading disabled")
}

func validateEvidenceSchema(root obj) error {
	evidenceSchemaOnce.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(windowsEvidenceSchema))
		if err != nil {
			evidenceSchemaErr = err
			return
		}
		compiler := jsonschema.NewCompiler()
		compiler.UseLoader(evidenceSchemaLoader{})
		compiler.AssertFormat()
		if err = compiler.AddResource(windowsEvidenceSchemaURI, doc); err != nil {
			evidenceSchemaErr = err
			return
		}
		evidenceSchema, evidenceSchemaErr = compiler.Compile(windowsEvidenceSchemaURI)
	})
	if evidenceSchemaErr != nil {
		return safeEvidenceError("evidence_schema_unavailable")
	}
	if err := evidenceSchema.Validate(root); err != nil {
		return safeEvidenceError("evidence_schema_invalid")
	}
	return nil
}

func importWindowsEvidence(original, parsed []byte, root obj) (Report, error) {
	if str(root["schema"]) != "windows-evidence/v1alpha1" {
		return Report{}, safeEvidenceError("unsupported_evidence_version")
	}
	if err := validateEvidenceSchema(root); err != nil {
		return Report{}, err
	}
	var doc evidenceDoc
	decoder := json.NewDecoder(bytes.NewReader(parsed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return Report{}, safeEvidenceError("evidence_schema_invalid")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Report{}, safeEvidenceError("evidence_schema_invalid")
	}
	if err := validateEvidenceSemantics(root, doc); err != nil {
		return Report{}, err
	}

	digest := sha256Hex(original)
	report := Report{
		Schema: "advisory-report/v1alpha1", EngineVersion: appversion.Current,
		SourceKind: "windows_evidence", SourceSchema: doc.Schema, InputSHA256: digest,
		Coverage: "unavailable", Incident: "undetermined", Findings: []Finding{},
		Sources: []CoverageSource{}, Catalog: map[string]string{}, Applicability: "unknown",
		Change: "unknown", Restart: "unknown", Verification: "unknown",
		Limitations: []string{"historical_retention_unknown", "saved_evidence_is_provider_reported"},
	}
	collection := outputEvidenceTime(doc.CollectionTime)
	analysis := outputEvidenceTime(doc.AnalysisTime)
	if collection.TimeUTC != "" {
		report.CollectedAt = collection.TimeUTC
	}
	meta := &EvidenceMetadata{
		Contract: doc.Schema, ProviderID: doc.Provider.ID, ProviderVersion: doc.Provider.Version,
		OriginKind: doc.Origin.Kind, OriginLabel: doc.Origin.Label, ArchiveID: doc.Origin.ArchiveID,
		CollectionTime: collection, AnalysisTime: analysis, Components: []EvidenceComponent{},
	}
	report.Evidence = meta

	capabilities := make(map[string]evidenceCapability, len(doc.Capabilities))
	capSourceStatus := make(map[string]string, len(doc.Capabilities))
	for index, capability := range doc.Capabilities {
		capabilities[capability.ID] = capability
		status := "unavailable"
		switch capability.Outcome {
		case "complete":
			status = "read_as_reported"
		case "partial":
			status = "partial"
		}
		capSourceStatus[capability.ID] = status
		reasons := []string{}
		if capability.ReasonCode != "" {
			reasons = append(reasons, capability.ReasonCode)
		}
		counts := map[string]int{
			"expected":       capability.Coverage.Expected,
			"observed":       capability.Coverage.Observed,
			"evidence_items": capability.Coverage.Observed,
			"findings":       0,
		}
		report.Sources = append(report.Sources, CoverageSource{
			Source: "windows_evidence", CapabilityID: capability.ID, Label: capability.Label,
			Outcome: capability.Outcome, CoverageUnit: capability.Coverage.Unit, Scope: fmt.Sprintf("capability-%03d", index+1), Status: status,
			ReasonCodes: reasons, Counts: counts, References: makeEvidenceReferences(capability.SourceReferences),
		})
	}

	for _, component := range doc.Components {
		meta.Components = append(meta.Components, EvidenceComponent{
			ID: component.ID, Label: component.Label, CapabilityID: component.CapabilityID,
			References: makeEvidenceReferences(component.SourceReferences),
		})
	}

	findingsPerCapability := make(map[string]int)
	identityIndexes := map[string]int{}
	pointerIndexes := map[string]int{}
	capabilitySets := []map[string]bool{}
	for _, source := range doc.Findings {
		if status := capSourceStatus[source.CapabilityID]; status != "read_as_reported" && status != "partial" {
			return Report{}, safeEvidenceError("evidence_outcome_conflict")
		}
		kind := source.Kind
		eventTime := ""
		if source.EventTimeUTC != nil {
			parsedTime, _ := parseTime(*source.EventTimeUTC)
			eventTime = parsedTime.Format(time.RFC3339Nano)
		}
		componentID := source.ComponentID
		refs := makeEvidenceReferences(source.SourceReferences)
		f := Finding{
			Family: "windows_evidence", Kind: kind, CapabilityID: source.CapabilityID, CapabilityIDs: []string{source.CapabilityID},
			EventTime: eventTime, EventTimeClaims: nonempty(eventTime), ComponentID: componentID,
			Label: source.Label, Classifications: []string{kind}, IdentityStrength: "weak",
			SourceScopeID: source.SourceScopeID, ArchiveID: source.ArchiveID, Channel: source.Channel,
			References: refs,
		}
		if source.EventID != nil {
			f.EventIDText = *source.EventID
		}
		if source.RecordID != nil {
			f.RecordID = *source.RecordID
		}
		if source.RecordID != nil && source.SourceScopeID != "" && source.Channel != "" {
			archive := source.ArchiveID
			if archive == "" && doc.Origin.Kind == "preserved_archive" {
				archive = doc.Origin.ArchiveID
			}
			f.ArchiveID = archive
			f.IdentityStrength = "strong"
		}
		key := ""
		if f.IdentityStrength == "strong" {
			key = fmt.Sprintf("id|%s|%s|%s|%s", f.ArchiveID, source.SourceScopeID, source.Channel, f.RecordID)
		}
		if key == "" && len(refs) == 1 {
			key = fmt.Sprintf("ptr|%s|%s|%s|%s", f.ArchiveID, source.SourceScopeID, source.Channel, source.SourceReferences[0])
		}
		idx, exists := -1, false
		if key != "" {
			if strings.HasPrefix(key, "id|") {
				idx, exists = identityIndexes[key]
			} else {
				idx, exists = pointerIndexes[key]
			}
		}
		if exists {
			old := &report.Findings[idx]
			old.References = uniqueReferences(append(old.References, refs...))
			old.Classifications = unique(append(old.Classifications, kind))
			old.CapabilityIDs = unique(append(old.CapabilityIDs, source.CapabilityID))
			if old.CapabilityID == "" || source.CapabilityID < old.CapabilityID {
				old.CapabilityID = source.CapabilityID
			}
			if eventTime != "" {
				old.EventTimeClaims = unique(append(old.EventTimeClaims, eventTime))
				if len(old.EventTimeClaims) == 1 {
					old.EventTime = eventTime
				} else {
					old.EventTime = ""
					old.Warnings = unique(append(old.Warnings, "source_disagreement"))
				}
			}
			if source.EventID != nil {
				old.EventIDTextClaims = unique(append(old.EventIDTextClaims, *source.EventID))
				if len(old.EventIDTextClaims) == 1 {
					old.EventIDText = *source.EventID
				} else {
					old.EventIDText = ""
					old.Warnings = unique(append(old.Warnings, "source_disagreement"))
				}
			}
			if componentID != "" {
				old.ComponentIDClaims = unique(append(old.ComponentIDClaims, componentID))
			}
			if len(old.ComponentIDClaims) > 1 {
				old.ComponentID = ""
				old.Warnings = unique(append(old.Warnings, "source_disagreement"))
			}
			if !capabilitySets[idx][source.CapabilityID] {
				capabilitySets[idx][source.CapabilityID] = true
				findingsPerCapability[source.CapabilityID]++
			}
		} else {
			f.ID = fmt.Sprintf("finding-%06d", len(report.Findings)+1)
			if source.EventID != nil {
				f.EventIDTextClaims = []string{*source.EventID}
			}
			if componentID != "" {
				f.ComponentIDClaims = []string{componentID}
			}
			report.Findings = append(report.Findings, f)
			findingsPerCapability[source.CapabilityID]++
			capabilitySets = append(capabilitySets, map[string]bool{source.CapabilityID: true})
			idx = len(report.Findings) - 1
			if key != "" {
				if strings.HasPrefix(key, "id|") {
					identityIndexes[key] = idx
				} else {
					pointerIndexes[key] = idx
				}
			}
		}
	}
	for i := range report.Sources {
		id := report.Sources[i].CapabilityID
		report.Sources[i].Counts["findings"] = findingsPerCapability[id]
		if report.Sources[i].CoverageUnit == "records" && report.Sources[i].Counts["findings"] > report.Sources[i].Counts["observed"] {
			return Report{}, safeEvidenceError("evidence_findings_exceed_coverage")
		}
	}
	for _, finding := range report.Findings {
		if finding.IdentityStrength == "weak" {
			report.Limitations = unique(append(report.Limitations, "record_identity_incomplete"))
		}
	}
	for _, finding := range report.Findings {
		for _, kind := range finding.Classifications {
			if kind == "indicator_match" || kind == "behavioral_lead" {
				report.Incident = "review_required"
			}
		}
	}
	report.UniqueRecords = len(report.Findings)
	report.Coverage = calculateEvidenceCoverage(report.Sources)
	return report, nil
}

func uniqueReferences(in []Reference) []Reference {
	seen := map[string]bool{}
	out := make([]Reference, 0, len(in))
	for _, r := range in {
		k := r.Pointer + "|" + r.Alias
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

func outputEvidenceTime(claim evidenceTimeClaim) EvidenceTime {
	out := EvidenceTime{Status: claim.Status}
	if claim.Status == "known" {
		t, _ := parseTime(claim.TimeUTC)
		out.TimeUTC = t.Format(time.RFC3339Nano)
	}
	return out
}

func makeEvidenceReferences(pointers []string) []Reference {
	seen := map[string]bool{}
	out := make([]Reference, 0, len(pointers))
	for _, pointer := range pointers {
		if seen[pointer] {
			continue
		}
		seen[pointer] = true
		out = append(out, Reference{Pointer: pointer, Alias: "evidence-" + pointerAlias(pointer)})
	}
	return out
}

func pointerAlias(pointer string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(pointer)))[:12]
}

func validateEvidenceSemantics(root obj, doc evidenceDoc) error {
	if doc.Origin.Kind == "preserved_archive" && doc.Origin.ArchiveID == "" {
		return safeEvidenceError("evidence_origin_inconsistent")
	}
	if doc.Origin.Kind == "windows_host_export" && doc.Origin.ArchiveID != "" {
		return safeEvidenceError("evidence_origin_inconsistent")
	}
	if doc.Origin.Label != "" && !safeEvidenceLabel(doc.Origin.Label, 256) {
		return safeEvidenceError("evidence_label_invalid")
	}
	if err := validateEvidenceTime(doc.CollectionTime); err != nil {
		return err
	}
	if err := validateEvidenceTime(doc.AnalysisTime); err != nil {
		return err
	}
	caps := make(map[string]evidenceCapability, len(doc.Capabilities))
	for _, capability := range doc.Capabilities {
		if _, exists := caps[capability.ID]; exists {
			return safeEvidenceError("evidence_duplicate_capability")
		}
		caps[capability.ID] = capability
		if !safeEvidenceLabel(capability.Label, 256) {
			return safeEvidenceError("evidence_label_invalid")
		}
		if capability.Coverage.Observed > capability.Coverage.Expected {
			return safeEvidenceError("evidence_coverage_inconsistent")
		}
		validReason := false
		switch capability.Outcome {
		case "complete":
			validReason = capability.ReasonCode == "" && capability.Coverage.Expected > 0 && capability.Coverage.Observed == capability.Coverage.Expected
		case "partial":
			validReason = capability.ReasonCode == "incomplete_coverage" && capability.Coverage.Expected > 0 && capability.Coverage.Observed < capability.Coverage.Expected
		case "access_denied":
			validReason = capability.ReasonCode == "access_denied" && capability.Coverage.Expected > 0 && capability.Coverage.Observed == 0
		case "unavailable":
			validReason = (capability.ReasonCode == "audit_channel_unavailable" || capability.ReasonCode == "source_unavailable") && capability.Coverage.Observed == 0
		case "disabled":
			validReason = capability.ReasonCode == "feature_disabled" && capability.Coverage.Observed == 0
		case "blocked":
			validReason = capability.ReasonCode == "check_blocked" && capability.Coverage.Observed == 0
		case "unknown":
			validReason = capability.ReasonCode == "ambiguous_status_label" && capability.Coverage.Observed == 0
		case "architecture_limited":
			validReason = capability.ReasonCode == "architecture_limited" && capability.Coverage.Observed == 0
		}
		if !validReason {
			return safeEvidenceError("evidence_outcome_inconsistent")
		}
		if err := validatePointers(root, capability.SourceReferences); err != nil {
			return err
		}
	}
	components := make(map[string]evidenceComponent, len(doc.Components))
	for _, component := range doc.Components {
		if _, exists := components[component.ID]; exists {
			return safeEvidenceError("evidence_duplicate_component")
		}
		if !safeEvidenceLabel(component.Label, 256) {
			return safeEvidenceError("evidence_label_invalid")
		}
		if _, exists := caps[component.CapabilityID]; !exists {
			return safeEvidenceError("evidence_component_capability_missing")
		}
		if err := validatePointers(root, component.SourceReferences); err != nil {
			return err
		}
		components[component.ID] = component
	}
	for _, finding := range doc.Findings {
		capability, exists := caps[finding.CapabilityID]
		if !exists {
			return safeEvidenceError("evidence_finding_capability_missing")
		}
		if capability.Outcome != "complete" && capability.Outcome != "partial" {
			return safeEvidenceError("evidence_outcome_conflict")
		}
		if !safeEvidenceLabel(finding.Label, 512) {
			return safeEvidenceError("evidence_label_invalid")
		}
		if finding.ComponentID != "" {
			component, exists := components[finding.ComponentID]
			if !exists || component.CapabilityID != finding.CapabilityID {
				return safeEvidenceError("evidence_component_inconsistent")
			}
		}
		if finding.EventTimeUTC != nil {
			if _, err := parseTime(*finding.EventTimeUTC); err != nil {
				return safeEvidenceError("evidence_event_time_invalid")
			}
		}
		for _, identifier := range []*string{finding.RecordID, finding.EventID} {
			if identifier != nil {
				if len(*identifier) == 0 || len(*identifier) > 20 {
					return safeEvidenceError("evidence_identifier_invalid")
				}
				if _, err := strconv.ParseUint(*identifier, 10, 64); err != nil {
					return safeEvidenceError("evidence_identifier_invalid")
				}
			}
		}
		if err := validatePointers(root, finding.SourceReferences); err != nil {
			return err
		}
	}
	observedFindings := map[string]int{}
	for _, finding := range doc.Findings {
		observedFindings[finding.CapabilityID]++
	}
	for id, cap := range caps {
		if cap.Coverage.Unit == "records" && cap.Coverage.Observed == 0 && observedFindings[id] > 0 {
			return safeEvidenceError("evidence_findings_exceed_coverage")
		}
	}
	return nil
}

func validateEvidenceTime(claim evidenceTimeClaim) error {
	switch claim.Status {
	case "known":
		if _, err := parseTime(claim.TimeUTC); err != nil {
			return safeEvidenceError("evidence_time_invalid")
		}
	case "unknown":
		if claim.TimeUTC != "" {
			return safeEvidenceError("evidence_time_invalid")
		}
	default:
		return safeEvidenceError("evidence_time_invalid")
	}
	return nil
}

func safeEvidenceLabel(label string, max int) bool {
	trimmed := strings.TrimSpace(label)
	if label == "" || len(label) > max || !utf8.ValidString(label) || trimmed == "" {
		return false
	}
	if strings.Contains(label, `\`) || strings.HasPrefix(trimmed, "/") || strings.Contains(strings.ToLower(label), ":/") {
		return false
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validatePointers(root obj, pointers []string) error {
	for _, pointer := range pointers {
		if _, ok := resolveJSONPointer(root, pointer); !ok {
			return safeEvidenceError("evidence_reference_invalid")
		}
	}
	return nil
}

func resolveJSONPointer(root any, pointer string) (any, bool) {
	if pointer == "" || pointer[0] != '/' {
		return nil, false
	}
	current := root
	for _, token := range strings.Split(pointer[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch value := current.(type) {
		case map[string]any:
			var ok bool
			current, ok = value[token]
			if !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(token)
			if err != nil || i < 0 || i >= len(value) {
				return nil, false
			}
			current = value[i]
		default:
			return nil, false
		}
	}
	return current, true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}
