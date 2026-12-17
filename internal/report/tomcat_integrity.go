package report

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"

	appversion "github.com/SecuritahGuy/caselantern/internal/version"
)

const tomcatIntegritySchema = "tomcat-response-integrity/v1alpha1"

var errTomcatIntegrity = errors.New("invalid Tomcat response integrity evidence")

type attemptKey struct {
	Run     string `json:"run"`
	Attempt string `json:"attempt"`
}

func (k attemptKey) usable() bool {
	return strings.TrimSpace(k.Run) != "" && strings.TrimSpace(k.Attempt) != ""
}

func (k attemptKey) bounded() bool {
	return len(k.Run) <= 128 && len(k.Attempt) <= 128
}

type issuedResponse struct {
	attemptKey
	Expected     string `json:"expected"`
	Backend      string `json:"backend"`
	AsyncAtClose *bool  `json:"async_at_close"`
	Status       *int   `json:"status"`
	Edge         string `json:"edge"`
}

type receivedResponse struct {
	attemptKey
	Observed string `json:"observed"`
}

type responseIntegrityInput struct {
	Schema   string              `json:"schema"`
	Issued   []*issuedResponse   `json:"issued"`
	Received []*receivedResponse `json:"received"`
}

type keyOccurrence struct {
	first int
	count int
}

func recordOccurrence(index map[attemptKey]keyOccurrence, key attemptKey, pos int) {
	entry := index[key]
	if entry.count == 0 {
		entry.first = pos
	}
	entry.count++
	index[key] = entry
}

func importTomcatIntegrity(original, raw []byte) (Report, error) {
	const maxRows = 10000
	var doc responseIntegrityInput
	if err := jsonv2.Unmarshal(raw, &doc, jsonv2.RejectUnknownMembers(true)); err != nil ||
		doc.Schema != tomcatIntegritySchema || doc.Issued == nil || doc.Received == nil ||
		len(doc.Issued) > maxRows || len(doc.Received) > maxRows {
		return Report{}, errTomcatIntegrity
	}

	issued := make(map[attemptKey]keyOccurrence, len(doc.Issued))
	received := make(map[attemptKey]keyOccurrence, len(doc.Received))
	for i, row := range doc.Received {
		if row == nil || !row.bounded() || len(row.Observed) > 512 {
			return Report{}, errTomcatIntegrity
		}
		if row.usable() {
			recordOccurrence(received, row.attemptKey, i)
		}
	}
	for i, row := range doc.Issued {
		if row == nil || !row.bounded() || len(row.Expected) > 512 || len(row.Edge) > 32 ||
			(row.Status != nil && (*row.Status < 100 || *row.Status > 599)) {
			return Report{}, errTomcatIntegrity
		}
		switch row.Backend {
		case "", "unknown", "http1", "h2", "h2c":
		default:
			return Report{}, errTomcatIntegrity
		}
		if row.usable() {
			recordOccurrence(issued, row.attemptKey, i)
		}
	}

	r := Report{
		Schema: "advisory-report/v1alpha1", EngineVersion: appversion.Current,
		SourceKind: "tomcat_response_integrity", SourceSchema: tomcatIntegritySchema,
		InputSHA256: sha256Hex(original), Incident: "undetermined",
		Findings: []Finding{}, Catalog: map[string]string{"advisory_id": "CVE-2026-136989"},
		Applicability: "unknown", Change: "unknown", Restart: "unknown", Verification: "unknown",
		Limitations: []string{"historical_retention_unknown", "saved_evidence_is_provider_reported", "producer_independence_runtime_and_cause_unverified"},
	}
	counts := map[string]int{
		"issued_rows": len(doc.Issued), "received_rows": len(doc.Received),
		"assessable_pairs": 0, "equal_pairs": 0, "mismatched_pairs": 0, "unassessable_issued_rows": 0,
		"orphan_received_rows": 0, "invalid_received_keys": 0,
		"issued_invalid_keys": 0, "issued_ambiguous_rows": 0, "issued_missing_counterpart": 0,
		"issued_missing_expected_marker": 0, "issued_missing_observed_marker": 0,
		"received_ambiguous_rows": 0, "received_missing_observed_marker": 0, "received_missing_expected_marker": 0,
		"mismatches_with_lifecycle_context": 0, "mismatches_with_contrary_context": 0, "mismatches_with_unknown_context": 0,
	}
	var knownContext int
	var context []Reference
	for i, row := range doc.Issued {
		class := row.lifecycleContext()
		if class != "unknown_context" {
			knownContext++
		}
		if class == "lifecycle_context" {
			context = append(context, integrityReference("issued", i))
		}

		candidate := received[row.attemptKey]
		reason := ""
		switch {
		case !row.usable():
			reason = "issued_invalid_keys"
		case issued[row.attemptKey].count > 1 || candidate.count > 1:
			reason = "issued_ambiguous_rows"
		case candidate.count == 0:
			reason = "issued_missing_counterpart"
		case strings.TrimSpace(row.Expected) == "":
			reason = "issued_missing_expected_marker"
		case strings.TrimSpace(doc.Received[candidate.first].Observed) == "":
			reason = "issued_missing_observed_marker"
		}
		if reason != "" {
			counts[reason]++
			counts["unassessable_issued_rows"]++
			continue
		}
		counts["assessable_pairs"]++
		if row.Expected == doc.Received[candidate.first].Observed {
			counts["equal_pairs"]++
			continue
		}
		counts["mismatched_pairs"]++
		counts["mismatches_with_"+class]++
		r.Findings = append(r.Findings, Finding{
			ID: fmt.Sprintf("finding-%06d", counts["mismatched_pairs"]), Family: "tomcat_response_integrity",
			Kind: "behavioral_lead", Classifications: []string{"response_marker_mismatch", "same_record_" + class},
			Label: "Expected and received response markers differ", IdentityStrength: "weak",
			References: []Reference{integrityReference("issued", i), integrityReference("received", candidate.first)},
		})
	}
	for _, row := range doc.Received {
		candidate := issued[row.attemptKey]
		switch {
		case !row.usable():
			counts["invalid_received_keys"]++
		case candidate.count == 0:
			counts["orphan_received_rows"]++
		case candidate.count > 1 || received[row.attemptKey].count > 1:
			counts["received_ambiguous_rows"]++
		case strings.TrimSpace(row.Observed) == "":
			counts["received_missing_observed_marker"]++
		case strings.TrimSpace(doc.Issued[candidate.first].Expected) == "":
			counts["received_missing_expected_marker"]++
		}
	}
	if counts["mismatched_pairs"] > 0 {
		r.Incident = "review_required"
	}
	r.UniqueRecords = counts["mismatched_pairs"]
	r.Coverage = integrityCoverage(counts["assessable_pairs"], counts["unassessable_issued_rows"]+counts["orphan_received_rows"]+counts["invalid_received_keys"])
	r.Sources = []CoverageSource{
		{Source: "response_integrity", Label: "Issued and received response evidence", Status: r.Coverage, Counts: counts},
		{Source: "lifecycle_context", Label: "Reported backend lifecycle context", Status: integrityCoverage(knownContext, len(doc.Issued)-knownContext),
			Counts:     map[string]int{"context_rows": len(context), "known_context_rows": knownContext, "unknown_context_rows": len(doc.Issued) - knownContext},
			References: context},
	}
	return r, nil
}

// lifecycleContext evaluates the two conditions on this record only.
func (r issuedResponse) lifecycleContext() string {
	if r.Backend == "http1" || (r.AsyncAtClose != nil && !*r.AsyncAtClose) {
		return "contrary_context"
	}
	if (r.Backend == "h2" || r.Backend == "h2c") && r.AsyncAtClose != nil && *r.AsyncAtClose {
		return "lifecycle_context"
	}
	return "unknown_context"
}

func (r Report) TomcatPairing() map[string]int {
	if r.SourceSchema == tomcatIntegritySchema {
		for _, source := range r.Sources {
			if source.Source == "response_integrity" {
				return source.Counts
			}
		}
	}
	return nil
}

func integrityCoverage(observed, gaps int) string {
	if observed == 0 {
		return "unavailable"
	}
	if gaps > 0 {
		return "partial"
	}
	return "read_as_reported"
}

func integrityReference(side string, index int) Reference {
	return Reference{
		Pointer: fmt.Sprintf("/%s/%d", side, index),
		Alias:   fmt.Sprintf("%s-%06d", side, index+1),
	}
}
