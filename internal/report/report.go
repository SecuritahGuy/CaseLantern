package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SecuritahGuy/caselantern/internal/change"
	appversion "github.com/SecuritahGuy/caselantern/internal/version"
)

const maxInput = 32 << 20

var webCounterFields = []string{"FilesDiscovered", "FilesCompleted", "FilesWithoutFieldsHeader", "RowsWithInvalidLayout", "RowsWithoutValidTimestamp", "RowsOutsideWindow", "RowsInWindow", "RowsWithoutRequestFields", "RowsWithUserAgent", "RowsWithClientIPAddress", "HeaderlessHTTPERRRows"}

type InputIOError struct{ err error }

func (e *InputIOError) Error() string { return "input I/O failure" }
func (e *InputIOError) Unwrap() error { return e.err }

func IsInputIOError(err error) bool {
	var target *InputIOError
	return errors.As(err, &target)
}

func inputIOError(err error) error {
	if err == nil {
		return nil
	}
	return &InputIOError{err: err}
}

type Reference struct {
	Pointer string `json:"pointer,omitempty"`
	Alias   string `json:"alias"`
	Line    *int   `json:"line,omitempty"`
}
type Finding struct {
	ID                string      `json:"id"`
	CapabilityID      string      `json:"capability_id,omitempty"`
	CapabilityIDs     []string    `json:"capability_ids,omitempty"`
	Family            string      `json:"family"`
	Kind              string      `json:"kind"`
	EventTime         string      `json:"event_time,omitempty"`
	EventTimeClaims   []string    `json:"event_time_claims,omitempty"`
	RecordID          string      `json:"record_id,omitempty"`
	EventID           *int        `json:"event_id,omitempty"`
	EventIDText       string      `json:"event_id_text,omitempty"`
	EventIDTextClaims []string    `json:"event_id_text_claims,omitempty"`
	SourceScopeID     string      `json:"source_scope_id,omitempty"`
	ArchiveID         string      `json:"archive_id,omitempty"`
	ComponentID       string      `json:"component_id,omitempty"`
	ComponentIDClaims []string    `json:"component_id_claims,omitempty"`
	Label             string      `json:"label,omitempty"`
	EventIDClaims     []int       `json:"event_id_claims,omitempty"`
	Channel           string      `json:"channel,omitempty"`
	Line              *int        `json:"line,omitempty"`
	Indicators        []string    `json:"indicators,omitempty"`
	Classifications   []string    `json:"classifications,omitempty"`
	IdentityStrength  string      `json:"identity_strength"`
	FileSHA256        string      `json:"file_sha256,omitempty"`
	References        []Reference `json:"references"`
	Warnings          []string    `json:"warnings,omitempty"`
}
type CoverageSource struct {
	Source       string         `json:"source"`
	CapabilityID string         `json:"capability_id,omitempty"`
	Label        string         `json:"label,omitempty"`
	Outcome      string         `json:"outcome,omitempty"`
	CoverageUnit string         `json:"coverage_unit,omitempty"`
	Scope        string         `json:"scope,omitempty"`
	Channel      string         `json:"channel,omitempty"`
	Status       string         `json:"status"`
	ReasonCodes  []string       `json:"reason_codes,omitempty"`
	Counts       map[string]int `json:"counts,omitempty"`
	References   []Reference    `json:"references,omitempty"`
}
type CoverageMetric struct {
	Source      string `json:"source"`
	Scope       string `json:"scope,omitempty"`
	Field       string `json:"field"`
	Numerator   int    `json:"numerator"`
	Denominator int    `json:"denominator"`
	Ratio       string `json:"ratio"`
}
type StatusClaim struct {
	Value     string    `json:"value"`
	Reference Reference `json:"reference"`
}
type DispositionClaim struct {
	Advisory         string    `json:"advisory"`
	Status           string    `json:"status"`
	BaselineStatuses []string  `json:"baseline_statuses,omitempty"`
	Restart          string    `json:"restart"`
	Reference        Reference `json:"reference"`
}
type Report struct {
	Schema              string                      `json:"schema"`
	EngineVersion       string                      `json:"engine_version"`
	SourceKind          string                      `json:"source_kind"`
	SourceSchema        string                      `json:"source_schema,omitempty"`
	InputSHA256         string                      `json:"input_sha256"`
	CollectedAt         string                      `json:"collected_at,omitempty"`
	Coverage            string                      `json:"coverage"`
	Incident            string                      `json:"incident"`
	UniqueRecords       int                         `json:"unique_records"`
	Findings            []Finding                   `json:"findings"`
	Sources             []CoverageSource            `json:"sources"`
	Catalog             map[string]string           `json:"catalog"`
	Applicability       string                      `json:"applicability"`
	Change              string                      `json:"change"`
	Restart             string                      `json:"restart"`
	Verification        string                      `json:"verification"`
	Limitations         []string                    `json:"limitations,omitempty"`
	EventWindows        []string                    `json:"event_windows,omitempty"`
	Metrics             []CoverageMetric            `json:"metrics,omitempty"`
	ApplicabilityClaims []StatusClaim               `json:"applicability_claims,omitempty"`
	ChangeClaims        []StatusClaim               `json:"change_claims,omitempty"`
	RestartClaims       []StatusClaim               `json:"restart_claims,omitempty"`
	Dispositions        []DispositionClaim          `json:"dispositions,omitempty"`
	Replay              *ReplayMetadata             `json:"replay,omitempty"`
	Evidence            *EvidenceMetadata           `json:"evidence,omitempty"`
	ChangePlan          *change.Plan                `json:"change_plan,omitempty"`
	ChangeReceipt       *change.ReceiptSummary      `json:"change_receipt,omitempty"`
	VerificationDetails *change.VerificationSummary `json:"verification_details,omitempty"`
}

type EvidenceTime struct {
	Status  string `json:"status"`
	TimeUTC string `json:"time_utc,omitempty"`
}

type EvidenceComponent struct {
	ID           string      `json:"id"`
	Label        string      `json:"label"`
	CapabilityID string      `json:"capability_id"`
	References   []Reference `json:"references"`
}

type EvidenceMetadata struct {
	Contract        string              `json:"contract"`
	ProviderID      string              `json:"provider_id"`
	ProviderVersion string              `json:"provider_version"`
	OriginKind      string              `json:"origin_kind"`
	OriginLabel     string              `json:"origin_label,omitempty"`
	ArchiveID       string              `json:"archive_id,omitempty"`
	CollectionTime  EvidenceTime        `json:"collection_time"`
	AnalysisTime    EvidenceTime        `json:"analysis_time"`
	Components      []EvidenceComponent `json:"components"`
}

type ReplayCheckCoverage struct {
	ID          string `json:"id"`
	Field       string `json:"field"`
	InWindow    int    `json:"in_window"`
	Assessable  int    `json:"assessable"`
	Unavailable int    `json:"unavailable"`
	Hits        int    `json:"hits"`
	Ratio       string `json:"ratio"`
}

type ReplayMetadata struct {
	Checks                 []ReplayCheckCoverage `json:"checks,omitempty"`
	InputFormat            string                `json:"input_format"`
	Review                 string                `json:"review,omitempty"`
	PackID                 string                `json:"pack_id"`
	PackVersion            string                `json:"pack_version"`
	PackSHA256             string                `json:"pack_sha256"`
	InputSHA256            string                `json:"input_sha256"`
	StartUTC               string                `json:"start_utc"`
	EndUTC                 string                `json:"end_utc"`
	AnalysisTimeUTC        string                `json:"analysis_time_utc"`
	OriginalCollectionTime string                `json:"original_collection_time"`
	TotalMatchRecords      int                   `json:"total_match_records"`
	RetainedMatchRecords   int                   `json:"retained_match_records"`
	OmittedMatchRecords    int                   `json:"omitted_match_records"`
	TotalCheckHits         int                   `json:"total_check_hits"`
	RetainedCheckHits      int                   `json:"retained_check_hits"`
	Counters               map[string]int        `json:"counters"`
}
type obj = map[string]any

var safeID = regexp.MustCompile(`^[A-Za-z0-9]+(?:[-.][A-Za-z0-9]+)*$`)
var webCoverageMetrics = map[string]string{
	"rows_with_client_ip_address": "client_ip_address",
	"rows_with_user_agent":        "user_agent",
}

func Import(path string) (Report, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return Report{}, inputIOError(e)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Report{}, errors.New("input is not a regular file")
	}
	f, e := os.Open(path)
	if e != nil {
		return Report{}, inputIOError(e)
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil {
		return Report{}, inputIOError(e)
	}
	if !os.SameFile(info, opened) {
		return Report{}, errors.New("input changed during open")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxInput+1))
	if e != nil {
		return Report{}, inputIOError(e)
	}
	if len(b) > maxInput {
		return Report{}, errors.New("input size limit")
	}
	original := b
	if bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}) {
		b = b[3:]
	}
	if !utf8.Valid(b) {
		return Report{}, errors.New("invalid UTF-8")
	}
	if !json.Valid(b) {
		return Report{}, errors.New("invalid JSON")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if e = d.Decode(&v); e != nil {
		return Report{}, e
	}
	if _, ok := v.(map[string]any); !ok {
		return Report{}, errors.New("document must be object")
	}
	if e = duplicates(b); e != nil {
		return Report{}, e
	}
	if e = limits(b); e != nil {
		return Report{}, e
	}
	root := v.(obj)
	if root["schema"] == tomcatIntegritySchema {
		return importTomcatIntegrity(original, b)
	}
	if _, hasSchema := root["schema"]; hasSchema {
		return importWindowsEvidence(original, b, root)
	}
	version, ok := root["SchemaVersion"].(string)
	if !ok || (version != "1.5" && version != "1.0") {
		return Report{}, errors.New("unknown schema")
	}
	collected, ok := root["CollectedAtUtc"].(string)
	if !ok {
		return Report{}, errors.New("missing collection time")
	}
	ct, e := parseTime(collected)
	if e != nil {
		return Report{}, errors.New("invalid collection time")
	}
	if version == "1.0" {
		we := getObj(root, "WindowsEventAssessment")
		if str(we["SourceMode"]) != "PreservedEVTX" {
			return Report{}, errors.New("unexpected 1.0 source mode")
		}
		if _, conflict := root["CompromiseAssessment"]; conflict {
			return Report{}, errors.New("conflicting schema markers")
		}
	} else {
		if _, ok := root["CompromiseAssessment"].(map[string]any); !ok {
			return Report{}, errors.New("missing 1.5 assessment structure")
		}
		we, exists := root["WindowsEventAssessment"].(map[string]any)
		if !exists {
			return Report{}, errors.New("missing 1.5 event assessment")
		}
		if mode := str(we["SourceMode"]); mode != "" && mode != "Live" {
			return Report{}, errors.New("conflicting schema markers")
		}
	}
	if e = validateConsumed(root, version); e != nil {
		return Report{}, e
	}
	sum := sha256.Sum256(original)
	r := Report{Schema: "advisory-report/v1alpha1", EngineVersion: appversion.Current, SourceKind: "iis_sentinel", SourceSchema: version, InputSHA256: hex.EncodeToString(sum[:]), CollectedAt: ct.Format(time.RFC3339Nano), Coverage: "unavailable", Incident: "undetermined", Findings: []Finding{}, Sources: []CoverageSource{}, Catalog: map[string]string{}, Applicability: "unknown", Change: "unknown", Restart: "unknown", Verification: "unknown", Limitations: []string{"historical_retention_unknown"}}
	add := func(f Finding) {
		f.ID = fmt.Sprintf("finding-%06d", len(r.Findings)+1)
		r.Findings = append(r.Findings, f)
	}
	type webKey struct {
		family, file string
		line         int
		weakRef      string
	}
	seenWeb := map[webKey]int{}
	webFileIdentity := map[int]string{}
	webTimeIdentity := map[int]string{}
	refAliases := map[string]string{}
	refAlias := func(pointer string) string {
		if alias, ok := refAliases[pointer]; ok {
			return alias
		}
		alias := fmt.Sprintf("ref-%06d", len(refAliases)+1)
		refAliases[pointer] = alias
		return alias
	}
	processWeb := func(arr []any, ptr string, family string) {
		for i, x := range arr {
			m, ok := x.(map[string]any)
			if !ok {
				continue
			}
			line := intVal(m["Line"])
			file := str(m["File"])
			key := webKey{family: family, file: file, line: line}
			if file == "" || line == 0 {
				key = webKey{family: family, weakRef: fmt.Sprintf("%s/%d", ptr, i)}
			}
			p := fmt.Sprintf("%s/%d", ptr, i)
			kind := allowKind(str(m["Kind"]))
			ind := []string{}
			if a, ok := m["Indicators"].([]any); ok {
				for _, z := range a {
					if q, ok := z.(map[string]any); ok {
						if id := allow(str(q["Id"]), ""); id != "" {
							ind = append(ind, id)
						}
					}
				}
			}
			if q, ok := m["Indicator"].(map[string]any); ok {
				if id := allow(str(q["Id"]), ""); id != "" {
					ind = append(ind, id)
				}
			}
			sort.Strings(ind)
			ind = unique(ind)
			t := ""
			if s := str(m["EventTimeUtc"]); s != "" {
				if q, er := parseTime(s); er == nil {
					t = q.Format(time.RFC3339Nano)
				}
			}
			if idx, exists := seenWeb[key]; exists {
				f := &r.Findings[idx]
				f.References = append(f.References, Reference{Pointer: p, Alias: refAlias(p)})
				rawTime := str(m["EventTimeUtc"])
				conflict := f.Kind != kind || !sameStrings(f.Indicators, ind) || (f.EventTime != "" && t != "" && f.EventTime != t) || (rawTime != "" && t == "")
				f.Classifications = unique(append(f.Classifications, kind))
				f.Indicators = unique(append(f.Indicators, ind...))
				f.EventTimeClaims = unique(append(f.EventTimeClaims, t))
				if f.EventTime == "" && t != "" {
					f.EventTime = t
				}
				if t == "" && str(m["EventTimeUtc"]) != "" {
					f.Warnings = unique(append(f.Warnings, "invalid_event_timestamp"))
					r.Sources = append(r.Sources, CoverageSource{Source: family, Status: "partial", ReasonCodes: []string{"invalid_event_timestamp"}})
				}
				if conflict || len(f.Classifications) > 1 || (contains(f.Warnings, "invalid_event_timestamp") && t != "") {
					f.Warnings = unique(append(f.Warnings, "source_disagreement"))
				}
				continue
			}
			var lp *int
			if line > 0 {
				lp = &line
			}
			f := Finding{Family: family, Kind: kind, EventTime: t, EventTimeClaims: nonempty(t), Line: lp, Indicators: ind, Classifications: []string{kind}, IdentityStrength: identityStrength(file != "" && line > 0), References: []Reference{{Pointer: p, Alias: "src-001"}}}
			if t == "" && str(m["EventTimeUtc"]) != "" {
				f.Warnings = []string{"invalid_event_timestamp"}
				r.Sources = append(r.Sources, CoverageSource{Source: family, Status: "partial", ReasonCodes: []string{"invalid_event_timestamp"}})
			}
			f.References[0].Alias = refAlias(p)
			add(f)
			idx := len(r.Findings) - 1
			webFileIdentity[idx] = file
			webTimeIdentity[idx] = t
			if key.weakRef == "" {
				seenWeb[key] = idx
			}
		}
	}
	if comp, ok := root["CompromiseAssessment"].(map[string]any); ok {
		processWeb(arr(comp["Findings"]), "/CompromiseAssessment/Findings", "iis")
		if locs, ok := comp["Locations"].([]any); ok {
			if len(locs) == 0 {
				r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
			}
			for i, l := range locs {
				if m, ok := l.(map[string]any); ok {
					scope := fmt.Sprintf("iis-location-%03d", i+1)
					processWeb(arr(m["Findings"]), fmt.Sprintf("/CompromiseAssessment/Locations/%d/Findings", i), "iis")
					if c, ok := m["Coverage"].(map[string]any); ok {
						counts := map[string]int{}
						coverageComplete := true
						for _, key := range webCounterFields {
							if value, present := c[key]; present && value != nil {
								counts[snake(key)] = intVal(value)
							} else {
								coverageComplete = false
							}
						}
						status := "read_as_reported"
						codes := []string{}
						if !coverageComplete {
							status = "partial"
							codes = append(codes, "coverage_incomplete")
						}
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Scope: scope, Status: status, ReasonCodes: codes, Counts: counts})
					} else {
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Scope: scope, Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
					}
					if m["Truncated"] == true {
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Scope: scope, Status: "partial", ReasonCodes: []string{"source_truncated"}})
					} else if v, ok := m["Truncated"]; !ok || v == nil {
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Scope: scope, Status: "partial", ReasonCodes: []string{"coverage_incomplete"}})
					}
					if len(arr(m["Errors"])) > 0 {
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Scope: scope, Status: "partial", ReasonCodes: []string{"source_errors"}})
					}
				}
			}
		} else {
			r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
		}
	}
	processWeb(arr(getObj(root, "HttpErrAssessment")["Findings"]), "/HttpErrAssessment/Findings", "httperr")
	if version == "1.5" {
		for _, item := range []struct{ key, source string }{{"HttpErrAssessment", "httperr"}, {"IndicatorCatalog", "indicator_catalog"}, {"FileEvidence", "file_evidence"}, {"IISLogDiscovery", "iis_log_discovery"}, {"PatchCompliance", "applicability"}, {"Configuration", "configuration"}, {"Exposure", "exposure"}} {
			if _, ok := root[item.key]; !ok {
				r.Sources = append(r.Sources, CoverageSource{Source: item.source, Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
			}
		}
	}
	for _, spec := range []struct {
		name string
		m    obj
	}{{"iis", getObj(root, "CompromiseAssessment")}, {"httperr", getObj(root, "HttpErrAssessment")}, {"windows_events", getObj(root, "WindowsEventAssessment")}, {"file_evidence", getObj(root, "FileEvidence")}, {"iis_log_discovery", getObj(root, "IISLogDiscovery")}, {"configuration", getObj(root, "Configuration")}, {"exposure", getObj(root, "Exposure")}} {
		if len(spec.m) == 0 {
			continue
		}
		reasons := []string{}
		if len(arr(spec.m["Errors"])) > 0 {
			reasons = append(reasons, "source_errors")
		}
		if spec.m["Truncated"] == true {
			reasons = append(reasons, "source_truncated")
		} else if spec.name == "httperr" {
			if v, ok := spec.m["Truncated"]; !ok || v == nil {
				reasons = append(reasons, "coverage_incomplete")
			}
		}
		if len(reasons) > 0 {
			r.Sources = append(r.Sources, CoverageSource{Source: spec.name, Status: "partial", ReasonCodes: reasons})
		}
	}
	markWebDisagreements(r.Findings, webFileIdentity, webTimeIdentity)
	we := getObj(root, "WindowsEventAssessment")
	mode := str(we["SourceMode"])
	if mode != "" {
		if s, e := str(we["StartTimeUtc"]), str(we["EndTimeUtc"]); s != "" && e != "" {
			start, se := parseTime(s)
			end, ee := parseTime(e)
			if se == nil && ee == nil && end.After(start) {
				r.EventWindows = []string{start.Format(time.RFC3339Nano) + "/" + end.Format(time.RFC3339Nano)}
			} else {
				r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"invalid_event_window"}})
			}
		}
	}
	if len(arr(we["Coverage"])) == 0 {
		r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
	}
	sourceAliases := map[string]string{}
	sourceAliasCounts := map[string]int{}
	aliasFor := func(key, prefix string) string {
		if alias, ok := sourceAliases[key]; ok {
			return alias
		}
		sourceAliasCounts[prefix]++
		n := sourceAliasCounts[prefix]
		alias := fmt.Sprintf("%s-%03d", prefix, n)
		sourceAliases[key] = alias
		return alias
	}
	eventIndexes := map[string]int{}
	for i, x := range arr(we["Findings"]) {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		archive := str(m["ArchivePath"])
		rawChannel := str(m["Channel"])
		channel := allowChannel(rawChannel)
		record := numberString(m["RecordId"])
		if record != "" {
			if _, parseErr := strconv.ParseUint(record, 10, 64); parseErr != nil {
				return Report{}, errors.New("invalid record id")
			}
		}
		aliasKey := fmt.Sprintf("unscoped-event|%d", i)
		aliasPrefix := "unscoped-event"
		eventScope := aliasKey
		if archive != "" {
			eventScope = archive
			aliasKey = "archive|" + archive
			aliasPrefix = "archive"
		} else if mode == "Live" && rawChannel != "" {
			eventScope = "live|" + rawChannel
			aliasKey = eventScope
			aliasPrefix = "live-source"
		}
		strongEventIdentity := record != "" && rawChannel != "" && ((mode == "PreservedEVTX" && archive != "") || (mode == "Live" && archive == ""))
		key := fmt.Sprintf("weak-event|%d", i)
		if strongEventIdentity {
			key = fmt.Sprintf("%q|%q|%q", eventScope, rawChannel, record)
		}
		kind := allowKind(str(m["Kind"]))
		t := ""
		if q, er := parseTime(str(m["EventTimeUtc"])); er == nil {
			t = q.Format(time.RFC3339Nano)
		}
		p := fmt.Sprintf("/WindowsEventAssessment/Findings/%d", i)
		alias := aliasFor(aliasKey, aliasPrefix)
		ind := indicators(m)
		var incomingID *int
		if m["EventId"] != nil {
			id := intVal(m["EventId"])
			incomingID = &id
		}
		if idx, ok := eventIndexes[key]; ok {
			f := &r.Findings[idx]
			f.References = append(f.References, Reference{Pointer: p, Alias: alias})
			rawTime := str(m["EventTimeUtc"])
			conflict := f.Kind != kind || !sameStrings(f.Indicators, ind) || (f.EventTime != "" && t != "" && f.EventTime != t) || (rawTime != "" && t == "") || (f.EventID != nil && incomingID != nil && *f.EventID != *incomingID)
			f.Classifications = unique(append(f.Classifications, kind))
			f.Indicators = unique(append(f.Indicators, ind...))
			f.EventTimeClaims = unique(append(f.EventTimeClaims, t))
			if f.EventTime == "" && t != "" {
				f.EventTime = t
			}
			if f.EventID == nil && incomingID != nil {
				f.EventID = incomingID
			}
			if incomingID != nil {
				f.EventIDClaims = uniqueInts(append(f.EventIDClaims, *incomingID))
			}
			if t == "" && str(m["EventTimeUtc"]) != "" {
				f.Warnings = unique(append(f.Warnings, "invalid_event_timestamp"))
				r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"invalid_event_timestamp"}})
			}
			if conflict || len(f.Classifications) > 1 || (contains(f.Warnings, "invalid_event_timestamp") && t != "") {
				f.Warnings = unique(append(f.Warnings, "source_disagreement"))
			}
			continue
		}
		f := Finding{Family: "windows_event", Kind: kind, EventTime: t, EventTimeClaims: nonempty(t), RecordID: record, EventID: incomingID, EventIDClaims: uniqueInts(nonemptyInt(incomingID)), Indicators: ind, Channel: channel, IdentityStrength: identityStrength(strongEventIdentity), Classifications: []string{kind}, References: []Reference{{Pointer: p, Alias: alias}}}
		if t == "" && str(m["EventTimeUtc"]) != "" {
			f.Warnings = []string{"invalid_event_timestamp"}
			r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"invalid_event_timestamp"}})
		}
		add(f)
		if strongEventIdentity {
			eventIndexes[key] = len(r.Findings) - 1
		}
	}
	for i, c := range arr(we["Coverage"]) {
		if m, ok := c.(map[string]any); ok {
			archive := str(m["ArchivePath"])
			aliasKey := fmt.Sprintf("unscoped-event-source|%d", i)
			aliasPrefix := "unscoped-event-source"
			if archive != "" {
				aliasKey = "archive|" + archive
				aliasPrefix = "archive"
			} else if mode == "Live" && str(m["Channel"]) != "" {
				aliasKey = "live|" + str(m["Channel"])
				aliasPrefix = "live-source"
			}
			alias := aliasFor(aliasKey, aliasPrefix)
			counts := map[string]int{}
			for _, k := range []string{"EventsRead", "InvalidEvents", "EventsOutsideWindow", "EventsWithProcessLineage", "EventsWithoutProcessLineage", "EventsWithSHA256", "SysmonEventsWithoutSHA256"} {
				if v, exists := m[k]; exists && v != nil {
					counts[snake(k)] = intVal(v)
				}
			}
			status := "partial"
			codes := []string{}
			eventsRead, eventsReadPresent := m["EventsRead"]
			if !eventsReadPresent || eventsRead == nil {
				codes = append(codes, "coverage_incomplete")
			}
			switch str(m["Status"]) {
			case "Read", "NoMatchingEvents":
				if eventsReadPresent && eventsRead != nil && m["Truncated"] == false {
					status = "read_as_reported"
				} else {
					codes = append(codes, "coverage_incomplete")
				}
			case "Partial":
				codes = append(codes, "source_partial")
			case "Unavailable":
				codes = append(codes, "source_unavailable")
			default:
				codes = append(codes, "source_status_unknown")
			}
			if m["Truncated"] == true {
				status = "partial"
				codes = append(codes, "source_truncated")
			} else if v, ok := m["Truncated"]; !ok || v == nil {
				status = "partial"
				codes = append(codes, "coverage_incomplete")
			}
			if intVal(m["InvalidEvents"]) > 0 {
				status = "partial"
				codes = append(codes, "invalid_source_events")
			}
			r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Scope: alias, Channel: allowChannel(str(m["Channel"])), Status: status, ReasonCodes: unique(codes), Counts: counts})
			if m["Truncated"] == true {
				r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"source_truncated"}})
			}
			if str(m["Status"]) == "Unavailable" {
				r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"source_unavailable"}})
			}
		}
	}
	fileSection, hasFileSection := root["FileEvidence"]
	if fileEvidence, ok := fileSection.(map[string]any); hasFileSection && ok {
		files := arr(fileEvidence["Files"])
		matches := 0
		for _, v := range files {
			if m, ok := v.(map[string]any); ok && str(m["IndicatorStatus"]) == "Match" {
				matches++
			}
		}
		status := "read_as_reported"
		codes := []string{}
		if v, ok := fileEvidence["Files"]; !ok || v == nil {
			status = "partial"
			codes = append(codes, "coverage_unavailable")
		}
		r.Sources = append(r.Sources, CoverageSource{Source: "file_evidence", Status: status, ReasonCodes: codes, Counts: map[string]int{"files": len(files), "matches": matches}})
		fileIndexes := map[string]int{}
		for i, x := range files {
			m, ok := x.(map[string]any)
			if !ok || str(m["IndicatorStatus"]) != "Match" {
				continue
			}
			digest := str(m["SHA256"])
			if digest == "" {
				digest = str(m["FileSHA256"])
			}
			if digest == "" {
				digest = str(m["Sha256"])
			}
			if digest != "" && !regexp.MustCompile(`(?i)^[a-f0-9]{64}$`).MatchString(digest) {
				r.Sources = append(r.Sources, CoverageSource{Source: "file_evidence", Status: "partial", ReasonCodes: []string{"invalid_evidence_digest"}})
				digest = ""
			}
			file := str(m["File"])
			if file == "" {
				file = str(m["Path"])
			}
			key := file + "|" + strings.ToLower(digest)
			p := fmt.Sprintf("/FileEvidence/Files/%d", i)
			alias := fmt.Sprintf("file-%03d", i+1)
			ind := indicators(m)
			if file != "" && digest != "" {
				if idx, ok := fileIndexes[key]; ok {
					f := &r.Findings[idx]
					f.References = append(f.References, Reference{Pointer: p, Alias: alias})
					conflict := !sameStrings(f.Indicators, ind)
					f.Indicators = unique(append(f.Indicators, ind...))
					if conflict {
						f.Warnings = unique(append(f.Warnings, "source_disagreement"))
					}
					continue
				}
			}
			add(Finding{Family: "file", Kind: "match", IdentityStrength: identityStrength(file != "" && digest != ""), FileSHA256: strings.ToLower(digest), Indicators: ind, Classifications: []string{"match"}, References: []Reference{{Pointer: p, Alias: alias}}})
			if file != "" && digest != "" {
				fileIndexes[key] = len(r.Findings) - 1
			}
		}
	} else if version == "1.5" {
		r.Sources = append(r.Sources, CoverageSource{Source: "file_evidence", Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
	}
	if http := getObj(root, "HttpErrAssessment"); len(http) > 0 {
		if c, ok := http["Coverage"].(map[string]any); ok {
			counts := map[string]int{}
			coverageComplete := true
			for _, k := range webCounterFields {
				if v, exists := c[k]; exists && v != nil {
					counts[snake(k)] = intVal(v)
				} else {
					coverageComplete = false
				}
			}
			status := "read_as_reported"
			codes := []string{}
			if !coverageComplete {
				status = "partial"
				codes = append(codes, "coverage_incomplete")
			}
			r.Sources = append(r.Sources, CoverageSource{Source: "httperr", Status: status, ReasonCodes: codes, Counts: counts})
		} else {
			r.Sources = append(r.Sources, CoverageSource{Source: "httperr", Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
		}
	}
	if cat, ok := root["IndicatorCatalog"].(map[string]any); ok {
		r.Catalog["status"] = allowEnum(str(cat["Status"]), "loaded", "unavailable", "error", "unknown")
		if s := str(cat["AsOf"]); len(s) == 10 {
			if _, err := time.Parse("2006-01-02", s); err == nil {
				r.Catalog["as_of"] = s
			}
		}
		status := "read_as_reported"
		codes := []string{}
		if r.Catalog["status"] != "loaded" {
			status = "partial"
			codes = append(codes, "catalog_unavailable")
		}
		if len(arr(cat["Errors"])) > 0 {
			status = "partial"
			codes = append(codes, "source_errors")
		}
		r.Sources = append(r.Sources, CoverageSource{Source: "indicator_catalog", Status: status, ReasonCodes: codes})
	}
	if pc, ok := root["PatchCompliance"].(map[string]any); ok {
		r.Restart = allowEnum(str(pc["RebootStatus"]), "pending", "notrequired", "unknown", "required")
		if _, present := pc["RebootStatus"]; present {
			r.RestartClaims = append(r.RestartClaims, statusClaim(r.Restart, "/PatchCompliance/RebootStatus", "claim-restart-patch"))
		}
		if a, ok := pc["Applicability"].(map[string]any); ok {
			r.Applicability = allowEnum(str(a["ApplicabilityStatus"]), "applicable", "notapplicable", "unknown", "inconclusive")
			if _, present := a["ApplicabilityStatus"]; present {
				r.ApplicabilityClaims = append(r.ApplicabilityClaims, statusClaim(r.Applicability, "/PatchCompliance/Applicability/ApplicabilityStatus", "claim-applicability"))
			}
			for i, claim := range arr(a["Checks"]) {
				if cm, ok := claim.(map[string]any); ok {
					r.ApplicabilityClaims = append(r.ApplicabilityClaims, statusClaim(allowEnum(str(cm["Status"]), "baselineobserved", "applicable", "notapplicable", "unknown", "inconclusive"), fmt.Sprintf("/PatchCompliance/Applicability/Checks/%d/Status", i), fmt.Sprintf("claim-applicability-%03d", i+1)))
				}
			}
			if arr(a["Checks"]) != nil {
				r.Sources = append(r.Sources, CoverageSource{Source: "applicability", Status: "read_as_reported", Counts: map[string]int{"checks": len(arr(a["Checks"]))}})
			}
		}
	}
	if rs := getObj(root, "RestartEvidence"); len(rs) > 0 {
		r.Restart = allowEnum(str(rs["Status"]), "pending", "notrequired", "unknown", "required", "observed", "notobservedafterinstallation", "bootobservedafterinstallation")
		if _, present := rs["Status"]; present {
			r.RestartClaims = append(r.RestartClaims, statusClaim(r.Restart, "/RestartEvidence/Status", "claim-restart-evidence"))
		}
		if _, present := rs["PendingRebootStatus"]; present {
			claim := allowEnum(str(rs["PendingRebootStatus"]), "pending", "notrequired", "unknown", "required")
			r.RestartClaims = append(r.RestartClaims, statusClaim(claim, "/RestartEvidence/PendingRebootStatus", "claim-pending-reboot"))
		}
	}
	if dispositions, ok := root["RemediationDispositions"].([]any); ok {
		for i, v := range dispositions {
			if m, ok := v.(map[string]any); ok {
				r.Change = allowEnum(str(m["RemediationStatus"]), "unknown", "notstarted", "planned", "completed", "failed", "partial", "baselineobserved")
				r.ChangeClaims = append(r.ChangeClaims, statusClaim(r.Change, fmt.Sprintf("/RemediationDispositions/%d/RemediationStatus", i), fmt.Sprintf("claim-remediation-%03d", i+1)))
				advisory := ""
				if len(str(m["CVE"])) <= 20 && regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{1,10}$`).MatchString(str(m["CVE"])) {
					advisory = str(m["CVE"])
				}
				baseline := []string{}
				for _, b := range arr(m["BaselineEvidence"]) {
					if bm, ok := b.(map[string]any); ok {
						baseline = append(baseline, allowEnum(str(bm["Status"]), "baselineobserved", "baselinenotobserved", "unknown", "applicable", "notapplicable"))
					}
				}
				r.Dispositions = append(r.Dispositions, DispositionClaim{Advisory: advisory, Status: r.Change, BaselineStatuses: unique(baseline), Restart: allowEnum(str(m["RebootStatus"]), "pending", "notrequired", "unknown", "required"), Reference: Reference{Pointer: fmt.Sprintf("/RemediationDispositions/%d", i), Alias: fmt.Sprintf("disposition-%03d", i+1)}})
			}
		}
	}
	sort.Slice(r.ApplicabilityClaims, func(i, j int) bool {
		return r.ApplicabilityClaims[i].Reference.Pointer < r.ApplicabilityClaims[j].Reference.Pointer
	})
	sort.Slice(r.ChangeClaims, func(i, j int) bool { return r.ChangeClaims[i].Reference.Pointer < r.ChangeClaims[j].Reference.Pointer })
	sort.Slice(r.RestartClaims, func(i, j int) bool {
		return r.RestartClaims[i].Reference.Pointer < r.RestartClaims[j].Reference.Pointer
	})
	if len(r.ChangeClaims) > 0 {
		r.Change = r.ChangeClaims[0].Value
		for _, claim := range r.ChangeClaims[1:] {
			if claim.Value != r.Change {
				r.Change = "unknown"
				break
			}
		}
	}
	if disp, ok := root["IncidentDisposition"].(map[string]any); ok && str(disp["Status"]) == "InvestigationRequired" {
		r.Incident = "review_required"
	}
	if len(r.Findings) > 0 {
		r.Incident = "review_required"
	}
	r.Sources = normalizeCoverageSources(r.Sources)
	r.Coverage = calculateEvidenceCoverage(r.Sources)
	for _, s := range r.Sources {
		if d, ok := s.Counts["rows_in_window"]; ok {
			for key, field := range webCoverageMetrics {
				if n, exists := s.Counts[key]; exists {
					r.Metrics = append(r.Metrics, CoverageMetric{Source: s.Source, Scope: s.Scope, Field: field, Numerator: n, Denominator: d, Ratio: ratio(n, d)})
				}
			}
		}
	}
	sort.Slice(r.Metrics, func(i, j int) bool {
		if r.Metrics[i].Source != r.Metrics[j].Source {
			return r.Metrics[i].Source < r.Metrics[j].Source
		}
		if r.Metrics[i].Scope != r.Metrics[j].Scope {
			return r.Metrics[i].Scope < r.Metrics[j].Scope
		}
		return r.Metrics[i].Field < r.Metrics[j].Field
	})
	r.UniqueRecords = len(r.Findings)
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		at, aok := parseTime(a.EventTime)
		bt, bok := parseTime(b.EventTime)
		if aok != nil || bok != nil {
			if aok == nil {
				return true
			}
			if bok == nil {
				return false
			}
		} else if !at.Equal(bt) {
			return at.Before(bt)
		}
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		return a.ID < b.ID
	})
	return r, nil
}

func calculateEvidenceCoverage(sources []CoverageSource) string {
	observed, gap := false, false
	for _, source := range sources {
		if !isEvidenceSource(source.Source) {
			continue
		}
		if source.Status != "read_as_reported" {
			gap = true
		}
		for _, key := range []string{"rows_in_window", "events_read", "files", "files_completed", "evidence_items"} {
			if source.Counts[key] > 0 {
				observed = true
				break
			}
		}
	}
	if !observed {
		return "unavailable"
	}
	if gap {
		return "partial"
	}
	return "read_as_reported"
}

func normalizeCoverageSources(sources []CoverageSource) []CoverageSource {
	indices := make(map[string]int, len(sources))
	out := make([]CoverageSource, 0, len(sources))
	for _, source := range sources {
		key := source.Source + "\x00" + source.Scope + "\x00" + source.Channel
		if index, ok := indices[key]; ok {
			current := &out[index]
			if source.Status == "partial" || current.Status == "partial" {
				current.Status = "partial"
			} else if current.Status != source.Status {
				current.Status = "partial"
			}
			current.ReasonCodes = unique(append(current.ReasonCodes, source.ReasonCodes...))
			if current.Counts == nil && source.Counts != nil {
				current.Counts = make(map[string]int, len(source.Counts))
			}
			for name, value := range source.Counts {
				if prior, exists := current.Counts[name]; exists && prior != value {
					current.Status = "partial"
					current.ReasonCodes = unique(append(current.ReasonCodes, "coverage_count_disagreement"))
					delete(current.Counts, name)
				} else if !exists {
					current.Counts[name] = value
				}
			}
			continue
		}
		source.ReasonCodes = unique(source.ReasonCodes)
		indices[key] = len(out)
		out = append(out, source)
	}
	return out
}

func isEvidenceSource(source string) bool {
	switch source {
	case "iis_web", "iis", "httperr", "windows_events", "file_evidence", "iis_log_discovery", "configuration", "exposure", "windows_evidence":
		return true
	default:
		return false
	}
}

func markWebDisagreements(findings []Finding, files, times map[int]string) {
	type groupKey struct{ file, eventTime, indicator string }
	type representation struct {
		lines   map[int]bool
		indices map[int]bool
	}
	type representations struct {
		aggregate representation
		location  representation
	}
	newRep := func() representation {
		return representation{lines: make(map[int]bool), indices: make(map[int]bool)}
	}
	var hasAggregate, hasLocation bool
	for i := range findings {
		for _, reference := range findings[i].References {
			hasAggregate = hasAggregate || strings.HasPrefix(reference.Pointer, "/CompromiseAssessment/Findings/")
			hasLocation = hasLocation || strings.HasPrefix(reference.Pointer, "/CompromiseAssessment/Locations/")
		}
		if hasAggregate && hasLocation {
			break
		}
	}
	if !hasAggregate || !hasLocation {
		return
	}
	groups := make(map[groupKey]*representations)
	for i := range findings {
		f := &findings[i]
		if f.Family != "iis" || files[i] == "" || f.Line == nil {
			continue
		}
		aggregate, location := false, false
		for _, reference := range f.References {
			aggregate = aggregate || strings.HasPrefix(reference.Pointer, "/CompromiseAssessment/Findings/")
			location = location || strings.HasPrefix(reference.Pointer, "/CompromiseAssessment/Locations/")
		}
		if !aggregate && !location {
			continue
		}
		for _, indicator := range f.Indicators {
			key := groupKey{files[i], times[i], indicator}
			group := groups[key]
			if group == nil {
				group = &representations{aggregate: newRep(), location: newRep()}
				groups[key] = group
			}
			if aggregate {
				group.aggregate.lines[*f.Line] = true
				group.aggregate.indices[i] = true
			}
			if location {
				group.location.lines[*f.Line] = true
				group.location.indices[i] = true
			}
		}
	}
	for _, group := range groups {
		if len(group.aggregate.lines) == 0 || len(group.location.lines) == 0 || sameLineSet(group.aggregate.lines, group.location.lines) {
			continue
		}
		for i := range group.aggregate.indices {
			findings[i].Warnings = unique(append(findings[i].Warnings, "source_disagreement"))
		}
		for i := range group.location.indices {
			findings[i].Warnings = unique(append(findings[i].Warnings, "source_disagreement"))
		}
	}
}

func sameLineSet(a, b map[int]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for line := range a {
		if !b[line] {
			return false
		}
	}
	return true
}
func duplicates(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		t, e := d.Token()
		if e != nil {
			return e
		}
		del, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch del {
		case '{':
			seen := map[string]bool{}
			folded := map[string]string{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s := k.(string)
				if seen[s] {
					return errors.New("duplicate key")
				}
				fold := strings.ToLower(s)
				if prev, ok := folded[fold]; ok && prev != s {
					return errors.New("ambiguous key case")
				}
				folded[fold] = s
				seen[s] = true
				if e = walk(); e != nil {
					return e
				}
			}
			_, e = d.Token()
			return e
		case '[':
			for d.More() {
				if e = walk(); e != nil {
					return e
				}
			}
			_, e = d.Token()
			return e
		}
		return nil
	}
	if e := walk(); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func limits(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	depth, findings := 0, 0
	var walk func(string) error
	walk = func(key string) error {
		t, e := d.Token()
		if e != nil {
			return e
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		if delim == '{' || delim == '[' {
			depth++
			if depth > 64 {
				return errors.New("nesting limit")
			}
			defer func() { depth-- }()
		}
		switch delim {
		case '{':
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				if e = walk(fmt.Sprint(k)); e != nil {
					return e
				}
			}
			_, e = d.Token()
			return e
		case '[':
			for d.More() {
				if key == "Findings" {
					findings++
					if findings > 100000 {
						return errors.New("finding source limit")
					}
				}
				if e = walk(""); e != nil {
					return e
				}
			}
			_, e = d.Token()
			return e
		}
		return nil
	}
	if e := walk(""); e != nil {
		return e
	}
	if _, e := d.Token(); e != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func validateConsumed(root obj, version string) error {
	check := func(m obj, key, kind string) error {
		v, ok := m[key]
		if !ok || v == nil {
			return nil
		}
		valid := false
		switch kind {
		case "object":
			_, valid = v.(map[string]any)
		case "array":
			_, valid = v.([]any)
		case "string":
			_, valid = v.(string)
		case "bool":
			_, valid = v.(bool)
		case "number", "integer":
			_, valid = v.(json.Number)
		}
		if !valid {
			return fmt.Errorf("invalid type for %s", key)
		}
		if kind == "integer" {
			n, e := strconv.ParseInt(v.(json.Number).String(), 10, 64)
			if e != nil || n < 0 || n > int64(^uint(0)>>1) {
				return fmt.Errorf("invalid integer for %s", key)
			}
			if key == "Line" && n == 0 {
				return errors.New("invalid line number")
			}
		}
		return nil
	}
	for k, typ := range map[string]string{"CompromiseAssessment": "object", "HttpErrAssessment": "object", "WindowsEventAssessment": "object", "FileEvidence": "object", "PatchCompliance": "object", "IndicatorCatalog": "object", "IncidentDisposition": "object", "RestartEvidence": "object", "RemediationDispositions": "array"} {
		if e := check(root, k, typ); e != nil {
			return e
		}
	}
	for _, parent := range []string{"CompromiseAssessment", "HttpErrAssessment", "WindowsEventAssessment", "FileEvidence", "PatchCompliance", "IndicatorCatalog", "IncidentDisposition", "RestartEvidence", "Configuration", "IISLogDiscovery", "Exposure"} {
		m := getObj(root, parent)
		if m != nil {
			if e := check(m, "Errors", "array"); e != nil {
				return e
			}
			if parent == "CompromiseAssessment" || parent == "HttpErrAssessment" || parent == "WindowsEventAssessment" {
				if e := check(m, "Truncated", "bool"); e != nil {
					return e
				}
			}
			for _, v := range arr(m["Errors"]) {
				if v != nil {
					if _, ok := v.(string); !ok {
						return errors.New("invalid source error entry")
					}
				}
			}
		}
	}
	if e := check(root, "SchemaVersion", "string"); e != nil {
		return e
	}
	for _, pair := range []struct{ parent, key, typ string }{{"CompromiseAssessment", "Findings", "array"}, {"CompromiseAssessment", "Locations", "array"}, {"HttpErrAssessment", "Findings", "array"}, {"WindowsEventAssessment", "Findings", "array"}, {"WindowsEventAssessment", "Coverage", "array"}, {"FileEvidence", "Files", "array"}, {"RemediationDispositions", "", ""}} {
		if pair.parent == "RemediationDispositions" {
			continue
		}
		m := getObj(root, pair.parent)
		if e := check(m, pair.key, pair.typ); e != nil {
			return e
		}
	}
	if comp := getObj(root, "CompromiseAssessment"); comp != nil {
		for _, x := range arr(comp["Findings"]) {
			if _, ok := x.(map[string]any); !ok {
				return errors.New("invalid finding entry")
			}
		}
		for _, x := range arr(comp["Locations"]) {
			m, ok := x.(map[string]any)
			if !ok {
				return errors.New("invalid location entry")
			}
			if e := check(m, "Findings", "array"); e != nil {
				return e
			}
			if e := check(m, "Coverage", "object"); e != nil {
				return e
			}
			if e := check(m, "Errors", "array"); e != nil {
				return e
			}
			if e := check(m, "Truncated", "bool"); e != nil {
				return e
			}
			for _, f := range arr(m["Findings"]) {
				if _, ok := f.(map[string]any); !ok {
					return errors.New("invalid finding entry")
				}
			}
		}
	}
	for _, parent := range []string{"HttpErrAssessment", "WindowsEventAssessment"} {
		m := getObj(root, parent)
		for _, x := range arr(m["Findings"]) {
			if _, ok := x.(map[string]any); !ok {
				return errors.New("invalid finding entry")
			}
		}
	}
	for _, x := range arr(getObj(root, "WindowsEventAssessment")["Coverage"]) {
		if _, ok := x.(map[string]any); !ok {
			return errors.New("invalid coverage entry")
		}
	}
	checkFields := func(m obj, fields map[string]string) error {
		for key, typ := range fields {
			if e := check(m, key, typ); e != nil {
				return e
			}
		}
		return nil
	}
	webFields := map[string]string{"File": "string", "Line": "integer", "EventTimeUtc": "string", "Kind": "string"}
	for _, parent := range []string{"CompromiseAssessment", "HttpErrAssessment"} {
		m := getObj(root, parent)
		for _, x := range arr(m["Findings"]) {
			f := obj(x.(map[string]any))
			if e := checkFields(f, webFields); e != nil {
				return e
			}
			if e := check(f, "Indicator", "object"); e != nil {
				return e
			}
			if e := check(f, "Indicators", "array"); e != nil {
				return e
			}
			for _, ind := range arr(f["Indicators"]) {
				im, ok := ind.(map[string]any)
				if !ok {
					return errors.New("invalid indicator entry")
				}
				if e := check(im, "Id", "string"); e != nil {
					return e
				}
			}
			if im := getObj(f, "Indicator"); im != nil {
				if e := check(im, "Id", "string"); e != nil {
					return e
				}
			}
		}
	}
	comp := getObj(root, "CompromiseAssessment")
	for _, loc := range arr(comp["Locations"]) {
		lm := obj(loc.(map[string]any))
		for _, x := range arr(lm["Findings"]) {
			fm := obj(x.(map[string]any))
			if e := checkFields(fm, webFields); e != nil {
				return e
			}
			if e := check(fm, "Indicator", "object"); e != nil {
				return e
			}
			if e := check(fm, "Indicators", "array"); e != nil {
				return e
			}
			for _, v := range arr(fm["Indicators"]) {
				im, ok := v.(map[string]any)
				if !ok {
					return errors.New("invalid indicator entry")
				}
				if e := check(im, "Id", "string"); e != nil {
					return e
				}
			}
			if im := getObj(fm, "Indicator"); im != nil {
				if e := check(im, "Id", "string"); e != nil {
					return e
				}
			}
		}
		if c := getObj(lm, "Coverage"); c != nil {
			for _, k := range webCounterFields {
				if e := check(c, k, "integer"); e != nil {
					return e
				}
			}
		}
	}
	we := getObj(root, "WindowsEventAssessment")
	if e := check(we, "SourceMode", "string"); e != nil {
		return e
	}
	if e := check(we, "StartTimeUtc", "string"); e != nil {
		return e
	}
	if e := check(we, "EndTimeUtc", "string"); e != nil {
		return e
	}
	for _, x := range arr(we["Findings"]) {
		m := obj(x.(map[string]any))
		for k, typ := range map[string]string{"ArchivePath": "string", "Channel": "string", "EventTimeUtc": "string", "Kind": "string", "EventId": "integer"} {
			if e := check(m, k, typ); e != nil {
				return e
			}
		}
		if e := check(m, "Indicator", "object"); e != nil {
			return e
		}
		if e := check(m, "Indicators", "array"); e != nil {
			return e
		}
		for _, v := range arr(m["Indicators"]) {
			im, ok := v.(map[string]any)
			if !ok {
				return errors.New("invalid indicator entry")
			}
			if e := check(im, "Id", "string"); e != nil {
				return e
			}
		}
		if im := getObj(m, "Indicator"); im != nil {
			if e := check(im, "Id", "string"); e != nil {
				return e
			}
		}
		if v, ok := m["RecordId"]; ok && v != nil {
			if _, n := v.(json.Number); !n {
				if _, s := v.(string); !s {
					return errors.New("invalid type for RecordId")
				}
			}
		}
	}
	for _, x := range arr(we["Coverage"]) {
		m := obj(x.(map[string]any))
		for k, typ := range map[string]string{"ArchivePath": "string", "Channel": "string", "Status": "string", "Truncated": "bool", "EventsRead": "integer", "InvalidEvents": "integer", "EventsOutsideWindow": "integer", "EventsWithProcessLineage": "integer", "EventsWithoutProcessLineage": "integer", "EventsWithSHA256": "integer", "SysmonEventsWithoutSHA256": "integer"} {
			if e := check(m, k, typ); e != nil {
				return e
			}
		}
	}
	for _, x := range arr(getObj(root, "FileEvidence")["Files"]) {
		m, ok := x.(map[string]any)
		if !ok {
			return errors.New("invalid file evidence entry")
		}
		for k, typ := range map[string]string{"File": "string", "Path": "string", "IndicatorStatus": "string", "SHA256": "string", "Sha256": "string", "FileSHA256": "string"} {
			if e := check(m, k, typ); e != nil {
				return e
			}
		}
		if e := check(m, "Indicator", "object"); e != nil {
			return e
		}
		if im := getObj(m, "Indicator"); im != nil {
			if e := check(im, "Id", "string"); e != nil {
				return e
			}
		}
	}
	if http := getObj(root, "HttpErrAssessment"); http != nil {
		if c := getObj(http, "Coverage"); c != nil {
			for _, k := range webCounterFields {
				if e := check(c, k, "integer"); e != nil {
					return e
				}
			}
		}
	}
	if pc := getObj(root, "PatchCompliance"); pc != nil {
		if a := getObj(pc, "Applicability"); a != nil {
			for _, x := range arr(a["Checks"]) {
				m, ok := x.(map[string]any)
				if !ok {
					return errors.New("invalid applicability check")
				}
				if e := check(m, "Status", "string"); e != nil {
					return e
				}
			}
		}
	}
	if c := getObj(root, "IndicatorCatalog"); c != nil {
		if e := check(c, "Status", "string"); e != nil {
			return e
		}
		if e := check(c, "AsOf", "string"); e != nil {
			return e
		}
	}
	if pc := getObj(root, "PatchCompliance"); pc != nil {
		if e := check(pc, "RebootStatus", "string"); e != nil {
			return e
		}
		if e := check(pc, "Applicability", "object"); e != nil {
			return e
		}
		a := getObj(pc, "Applicability")
		if e := check(a, "ApplicabilityStatus", "string"); e != nil {
			return e
		}
		if e := check(a, "Checks", "array"); e != nil {
			return e
		}
	}
	if rs := getObj(root, "RestartEvidence"); rs != nil {
		if e := check(rs, "Status", "string"); e != nil {
			return e
		}
		if e := check(rs, "PendingRebootStatus", "string"); e != nil {
			return e
		}
	}
	if disp := getObj(root, "IncidentDisposition"); disp != nil {
		if e := check(disp, "Status", "string"); e != nil {
			return e
		}
	}
	for _, x := range arr(root["RemediationDispositions"]) {
		m, ok := x.(map[string]any)
		if !ok {
			return errors.New("invalid remediation entry")
		}
		if e := check(m, "RemediationStatus", "string"); e != nil {
			return e
		}
		if e := check(m, "CVE", "string"); e != nil {
			return e
		}
		if e := check(m, "RebootStatus", "string"); e != nil {
			return e
		}
		if e := check(m, "BaselineEvidence", "array"); e != nil {
			return e
		}
		for _, item := range arr(m["BaselineEvidence"]) {
			im, ok := item.(map[string]any)
			if !ok {
				return errors.New("invalid baseline claim")
			}
			if e := check(im, "Status", "string"); e != nil {
				return e
			}
		}
	}
	if version == "1.0" && str(getObj(root, "WindowsEventAssessment")["SourceMode"]) != "PreservedEVTX" {
		return errors.New("invalid preserved source mode")
	}
	return nil
}
func identityStrength(strong bool) string {
	if strong {
		return "strong"
	}
	return "weak"
}
func ratio(n, d int) string {
	if d <= 0 {
		return fmt.Sprintf("%d/%d (unknown)", n, d)
	}
	return fmt.Sprintf("%d/%d (%d%%)", n, d, (n*100)/d)
}
func statusClaim(value, pointer, alias string) StatusClaim {
	return StatusClaim{Value: value, Reference: Reference{Pointer: pointer, Alias: alias}}
}
func parseTime(s string) (time.Time, error) {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.0000000Z07:00"} {
		if t, e := time.Parse(l, s); e == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("bad time")
}
func getObj(v obj, k string) obj { m, _ := v[k].(map[string]any); return m }
func arr(v any) []any            { x, _ := v.([]any); return x }
func str(v any) string           { s, _ := v.(string); return s }
func intVal(v any) int           { n := numberString(v); var x int; _, _ = fmt.Sscan(n, &x); return x }
func numberString(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case string:
		return x
	}
	return ""
}
func allow(s, def string) string {
	if len(s) <= 80 && safeID.MatchString(s) {
		return s
	}
	return def
}
func allowEnum(s string, allowed ...string) string {
	v := strings.ToLower(s)
	for _, x := range allowed {
		if v == x {
			return v
		}
	}
	return "unknown"
}
func allowKind(s string) string {
	switch s {
	case "ReportedIndicator", "BehavioralLead", "RequestRejection", "match", "FileMatch":
		return s
	}
	return "unknown"
}
func allowChannel(s string) string {
	switch s {
	case "Security", "System", "Application", "Microsoft-Windows-Sysmon/Operational":
		return s
	}
	return "unknown"
}
func snake(s string) string {
	if s == "RowsWithClientIPAddress" {
		return "rows_with_client_ip_address"
	}
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
func unique(a []string) []string {
	m := map[string]bool{}
	b := []string{}
	for _, s := range a {
		if s != "" && !m[s] {
			m[s] = true
			b = append(b, s)
		}
	}
	sort.Strings(b)
	return b
}
func sameStrings(a, b []string) bool {
	a = unique(a)
	b = unique(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func contains(a []string, v string) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}
func indicators(m obj) []string {
	out := []string{}
	if xs, ok := m["Indicators"].([]any); ok {
		for _, v := range xs {
			if im, ok := v.(map[string]any); ok {
				if id := allow(str(im["Id"]), ""); id != "" {
					out = append(out, id)
				}
			}
		}
	}
	if im, ok := m["Indicator"].(map[string]any); ok {
		if id := allow(str(im["Id"]), ""); id != "" {
			out = append(out, id)
		}
	}
	return unique(out)
}
func uniqueInts(a []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, v := range a {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}
func nonempty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
func nonemptyInt(v *int) []int {
	if v == nil {
		return nil
	}
	return []int{*v}
}

var page = template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';"><title>CaseLantern advisory report</title><style>body{font:16px system-ui;max-width:960px;margin:auto;padding:1rem;color:#18212b}table{border-collapse:collapse;width:100%;overflow-wrap:anywhere;margin:0 0 1.5rem}th,td{border:1px solid #899;padding:.5rem;text-align:left}h1,h2{line-height:1.2}@media print{body{max-width:none}}</style></head><body><h1>CaseLantern advisory report</h1><h2>Investigation status: {{.Incident}}</h2><p>Coverage: {{.Coverage}} · Unique records: {{.UniqueRecords}}</p>{{with .Evidence}}<h2>Saved evidence provenance</h2><p>Contract: {{.Contract}} · Provider: {{.ProviderID}} {{.ProviderVersion}} · Origin: {{.OriginKind}} {{.OriginLabel}}{{if .ArchiveID}} · Archive: {{.ArchiveID}}{{end}}</p><p>Collection time: {{.CollectionTime.Status}}{{if .CollectionTime.TimeUTC}} · {{.CollectionTime.TimeUTC}}{{end}} · Analysis time: {{.AnalysisTime.Status}}{{if .AnalysisTime.TimeUTC}} · {{.AnalysisTime.TimeUTC}}{{end}}</p><h3>Components</h3><table><thead><tr><th>Stable component ID</th><th>Reported label</th><th>Capability</th><th>Source references</th></tr></thead><tbody>{{range .Components}}<tr><td>{{.ID}}</td><td>{{.Label}}</td><td>{{.CapabilityID}}</td><td>{{range .References}}{{.Pointer}} {{end}}</td></tr>{{end}}</tbody></table>{{end}}{{with .Replay}}<h2>Replay details</h2><p>Format: {{.InputFormat}} · Pack: {{.PackID}} {{.PackVersion}}{{if .Review}} · Review: {{.Review}}{{end}} · Analysis: {{.AnalysisTimeUTC}}</p><p>Window: {{.StartUTC}} through {{.EndUTC}} · Pack SHA-256: {{.PackSHA256}} · Input SHA-256: {{.InputSHA256}}</p>{{if index $.Catalog "advisory_id"}}<p>Advisory: {{index $.Catalog "advisory_id"}} · Revision: {{index $.Catalog "advisory_revision"}} · Map SHA-256: {{index $.Catalog "advisory_sha256"}} · Mapping: {{index $.Catalog "mapping_id"}}</p><p>Only the selected mapping was evaluated.</p>{{end}}<p>Review identifies guidance and does not authorize changes.</p>{{if .Checks}}<h3>Check evidence</h3><p>Assessable counts describe usable fields in the analysis window. Zero hits with usable values differs from an unavailable check.</p><table><thead><tr><th>Check</th><th>Field</th><th>In window</th><th>Assessable</th><th>Unavailable</th><th>Hits</th><th>Assessable ratio</th></tr></thead><tbody>{{range .Checks}}<tr><td>{{.ID}}</td><td>{{.Field}}</td><td>{{.InWindow}}</td><td>{{.Assessable}}</td><td>{{.Unavailable}}</td><td>{{.Hits}}</td><td>{{.Ratio}}</td></tr>{{end}}</tbody></table>{{end}}<p>Matching records: {{.RetainedMatchRecords}} retained of {{.TotalMatchRecords}} · {{.OmittedMatchRecords}} omitted · {{.TotalCheckHits}} total check hits</p>{{end}}{{with .TomcatPairing}}<h2>Tomcat response integrity evidence</h2><p>Advisory under review: {{index $.Catalog "advisory_id"}}. Input SHA-256: {{$.InputSHA256}}.</p><p>Compared {{.assessable_pairs}} of {{.issued_rows}} issued responses. Mismatches: {{.mismatched_pairs}}. Of these, {{.mismatches_with_lifecycle_context}} had both reported backend HTTP/2 and async activity at close on the same issued record. For {{.mismatches_with_contrary_context}}, the record ruled out at least one condition. For {{.mismatches_with_unknown_context}}, the available context could not resolve both conditions.</p><p>Producer independence, runtime status, and the cause of any difference remain unverified.</p>{{end}}{{if index .Catalog "version_result"}}<h2>Local runtime version</h2><p>Observation time {{.CollectedAt}} · Advisory {{index .Catalog "advisory_id"}} · observed version {{index .Catalog "observed_version"}} · result {{index .Catalog "version_result"}} · executable SHA-256 {{index .Catalog "executable_sha256"}} · advisory pack SHA-256 {{index .Catalog "version_pack_sha256"}}</p><p>The selected binary reported this version; running processes, vendor backports, authenticity and exploitation were not established. Outside listed ranges does not prove safety.</p>{{end}}<h2>Coverage gaps and next steps</h2><p>{{if not .VerificationDetails}}Active remediation verification is unknown.{{end}} Review source material and applicable servicing guidance; corroborate leads independently.</p><h3>Report limitations</h3><ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul><h3>Coverage by source</h3><table><thead><tr><th>Source</th><th>Capability</th><th>Reported label</th><th>Outcome</th><th>Coverage unit</th><th>Scope</th><th>Channel</th><th>Status</th><th>Reason codes</th><th>Counts</th><th>Source references</th></tr></thead><tbody>{{range .Sources}}<tr><td>{{.Source}}</td><td>{{.CapabilityID}}</td><td>{{.Label}}</td><td>{{.Outcome}}</td><td>{{.CoverageUnit}}</td><td>{{.Scope}}</td><td>{{.Channel}}</td><td>{{.Status}}</td><td>{{range .ReasonCodes}}{{.}} {{end}}</td><td>{{range $key,$value := .Counts}}{{$key}}: {{$value}} {{end}}</td><td>{{range .References}}{{.Pointer}} {{end}}</td></tr>{{end}}</tbody></table><h3>Field metrics</h3>{{if .Replay}}<p>Field metrics include match rates and assessable evidence; source coverage also accounts for malformed and out-of-window rows.</p>{{end}}<table><thead><tr><th>Source</th><th>Scope</th><th>Field</th><th>Count</th><th>{{if .Replay}}Ratio{{else}}Coverage ratio{{end}}</th></tr></thead><tbody>{{range .Metrics}}<tr><td>{{.Source}}</td><td>{{.Scope}}</td><td>{{.Field}}</td><td>{{.Numerator}} / {{.Denominator}}</td><td>{{.Ratio}}</td></tr>{{end}}</tbody></table><h2>Timeline and source references</h2><table><thead><tr><th>Time (UTC)</th><th>Time claims</th><th>Family</th><th>Classification</th><th>Finding label</th><th>Component</th><th>Capability</th><th>Indicators</th><th>Line</th><th>Event ID</th><th>Exact event ID text</th><th>Event ID claims</th><th>Record ID</th><th>Reported file SHA-256</th><th>Warnings</th><th>References</th></tr></thead><tbody>{{range .Findings}}<tr><td>{{.EventTime}}</td><td>{{range .EventTimeClaims}}{{.}} {{end}}</td><td>{{.Family}}</td><td>{{range .Classifications}}{{.}} {{end}}</td><td>{{.Label}}</td><td>{{.ComponentID}}</td><td>{{.CapabilityID}}</td><td>{{range .Indicators}}{{.}} {{end}}</td><td>{{if .Line}}{{.Line}}{{end}}</td><td>{{if .EventID}}{{.EventID}}{{end}}</td><td>{{.EventIDText}}</td><td>{{range .EventIDClaims}}{{.}} {{end}}</td><td>{{.RecordID}}</td><td>{{.FileSHA256}}</td><td>{{range .Warnings}}{{.}} {{end}}</td><td>{{range .References}}{{.Pointer}} {{end}}</td></tr>{{end}}</tbody></table>{{with .ChangePlan}}<h2>Proposed change plan</h2><p>Plan {{.PlanID}} ({{.Status}}) for case {{.Request.CaseID}}, asset {{.Request.Asset.ID}}, component {{.Request.ComponentID}}, advisory {{.Request.AdvisoryID}}. Actionable for service-owner review: {{.Actionable}}. Expires: {{.ExpiresAt}}</p><p>Requested revision: {{.Request.CurrentRevision}} to {{.Request.TargetRevision}} · responsible team: {{.Request.ResponsibleTeam}} · recovery route: {{.Request.RecoveryRoute}}</p><p>Plan blockers: {{range .Blockers}}{{.}} {{end}}</p>{{end}}{{with .ChangeReceipt}}<h2>External change receipt claim</h2><p>Receipt: {{.ReceiptID}} · linkage: {{.Linkage}} · status: {{.Status}} · outcome: {{.Outcome}} · reason: {{.ReasonCode}} · external job: {{.ExternalJobID}} · receipt SHA-256: {{.ReceiptSHA256}}</p><table><thead><tr><th>Acceptance check</th><th>Reported outcome</th><th>Restart pending</th><th>Reason code</th></tr></thead><tbody>{{range .Items}}<tr><td>{{.Check}}</td><td>{{.Outcome}}</td><td>{{.RestartPending}}</td><td>{{.ReasonCode}}</td></tr>{{end}}</tbody></table>{{end}}{{with .VerificationDetails}}<h2>Independent verification</h2><p>Status: {{.Status}} · changed since planning: {{.ChangedSincePlanning}} · reason: {{.ReasonCode}} · component: {{.ComponentID}} · target revision: {{.TargetRevision}} · observed: {{.ObservedAt}} · boot time: {{.BootTime}}</p><p>Provider claims are unauthenticated. Status describes the supplied observation at its reported time. Evaluated at {{.EvaluatedAt}}. Restart status from workflow evidence: {{.RestartStatus}}.</p><p>Evaluated plan SHA-256: {{.EvaluatedPlanSHA256}} · Observation document SHA-256: {{.ObservationSHA256}} · Provider-reported evidence SHA-256: {{.ReportedEvidenceSHA256}}</p>{{end}}<h2>Servicing, restart, and verification</h2><p>Applicability: {{.Applicability}} · Change claim: {{.Change}} · Restart: {{.Restart}} · Verification: {{.Verification}}</p><h3>Imported disposition claims</h3><table><thead><tr><th>Advisory</th><th>Remediation status</th><th>Baseline statuses</th><th>Restart claim</th><th>Source reference</th></tr></thead><tbody>{{range .Dispositions}}<tr><td>{{.Advisory}}</td><td>{{.Status}}</td><td>{{range .BaselineStatuses}}{{.}} {{end}}</td><td>{{.Restart}}</td><td>{{.Reference.Pointer}}</td></tr>{{end}}</tbody></table><h3>Applicability and restart claims</h3><table><thead><tr><th>Claim family</th><th>Value</th><th>Source reference</th></tr></thead><tbody>{{range .ApplicabilityClaims}}<tr><td>applicability</td><td>{{.Value}}</td><td>{{.Reference.Pointer}}</td></tr>{{end}}{{range .ChangeClaims}}<tr><td>change</td><td>{{.Value}}</td><td>{{.Reference.Pointer}}</td></tr>{{end}}{{range .RestartClaims}}<tr><td>restart</td><td>{{.Value}}</td><td>{{.Reference.Pointer}}</td></tr>{{end}}</tbody></table>{{if .EventWindows}}<h2>Event windows</h2><ul>{{range .EventWindows}}<li>{{.}}</li>{{end}}</ul>{{end}}</body></html>`))

func Write(dir string, r Report) error {
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	jsonPath := filepath.Join(dir, "report.json")
	jsonInfo, e := exclusive(jsonPath, append(b, '\n'))
	if e != nil {
		return e
	}
	var h bytes.Buffer
	if e = page.Execute(&h, r); e != nil {
		removeIfSame(jsonPath, jsonInfo)
		return e
	}
	if _, e = exclusive(filepath.Join(dir, "report.html"), h.Bytes()); e != nil {
		removeIfSame(jsonPath, jsonInfo)
		return e
	}
	return nil
}
func exclusive(path string, b []byte) (os.FileInfo, error) {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, e
	}
	info, statErr := f.Stat()
	_, e = f.Write(b)
	ce := f.Close()
	if e == nil {
		e = statErr
	}
	if e != nil {
		if info != nil {
			removeIfSame(path, info)
		}
		return nil, e
	}
	if ce != nil {
		removeIfSame(path, info)
		return nil, ce
	}
	return info, nil
}

func removeIfSame(path string, created os.FileInfo) {
	if created == nil {
		return
	}
	current, err := os.Lstat(path)
	if err == nil && os.SameFile(created, current) {
		_ = os.Remove(path)
	}
}
