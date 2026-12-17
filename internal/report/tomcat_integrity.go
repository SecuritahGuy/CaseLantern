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
		Limitations: []string{"historical_retention_unknown", "saved_evidence_is_provider_reported"},
	}
	var equal, mismatches, unassessable, orphan, invalidReceivedKey, knownContext int
	var context []Reference
	for i, row := range doc.Issued {
		ref := integrityReference("issued", i)
		if row.Backend == "http1" || ((row.Backend == "h2" || row.Backend == "h2c") && row.AsyncAtClose != nil) {
			knownContext++
		}
		if (row.Backend == "h2" || row.Backend == "h2c") && row.AsyncAtClose != nil && *row.AsyncAtClose {
			context = append(context, ref)
		}
		candidate := received[row.attemptKey]
		if !row.usable() || issued[row.attemptKey].count != 1 || candidate.count != 1 ||
			strings.TrimSpace(row.Expected) == "" || strings.TrimSpace(doc.Received[candidate.first].Observed) == "" {
			unassessable++
			continue
		}
		if row.Expected == doc.Received[candidate.first].Observed {
			equal++
			continue
		}
		mismatches++
		r.Findings = append(r.Findings, Finding{
			ID: fmt.Sprintf("finding-%06d", mismatches), Family: "tomcat_response_integrity",
			Kind: "behavioral_lead", Classifications: []string{"response_marker_mismatch"},
			Label: "Expected and received response markers differ", IdentityStrength: "weak",
			References: []Reference{ref, integrityReference("received", candidate.first)},
		})
	}
	for _, row := range doc.Received {
		if !row.usable() {
			invalidReceivedKey++
		} else if issued[row.attemptKey].count == 0 {
			orphan++
		}
	}
	if mismatches > 0 {
		r.Incident = "review_required"
	}
	r.UniqueRecords = mismatches
	r.Coverage = integrityCoverage(equal+mismatches, unassessable+orphan+invalidReceivedKey)
	r.Sources = []CoverageSource{
		{Source: "response_integrity", Label: "Issued and received response evidence", Status: r.Coverage,
			Counts: map[string]int{"issued_rows": len(doc.Issued), "received_rows": len(doc.Received),
				"assessable_pairs": equal + mismatches, "equal_pairs": equal, "mismatched_pairs": mismatches,
				"unassessable_issued_rows": unassessable, "orphan_received_rows": orphan, "invalid_received_keys": invalidReceivedKey}},
		{Source: "lifecycle_context", Label: "Reported backend lifecycle context", Status: integrityCoverage(knownContext, len(doc.Issued)-knownContext),
			Counts:     map[string]int{"context_rows": len(context), "known_context_rows": knownContext, "unknown_context_rows": len(doc.Issued) - knownContext},
			References: context},
	}
	return r, nil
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
