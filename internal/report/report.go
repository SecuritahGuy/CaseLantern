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
)

const maxInput = 32 << 20

type Reference struct {
	Pointer string `json:"pointer"`
	Alias   string `json:"alias"`
}
type Finding struct {
	ID               string      `json:"id"`
	Family           string      `json:"family"`
	Kind             string      `json:"kind"`
	EventTime        string      `json:"event_time,omitempty"`
	RecordID         string      `json:"record_id,omitempty"`
	EventID          *int        `json:"event_id,omitempty"`
	Channel          string      `json:"channel,omitempty"`
	Line             *int        `json:"line,omitempty"`
	Indicators       []string    `json:"indicators,omitempty"`
	Classifications  []string    `json:"classifications,omitempty"`
	IdentityStrength string      `json:"identity_strength"`
	FileSHA256       string      `json:"file_sha256,omitempty"`
	References       []Reference `json:"references"`
	Warnings         []string    `json:"warnings,omitempty"`
}
type CoverageSource struct {
	Source      string         `json:"source"`
	Scope       string         `json:"scope,omitempty"`
	Channel     string         `json:"channel,omitempty"`
	Status      string         `json:"status"`
	ReasonCodes []string       `json:"reason_codes,omitempty"`
	Counts      map[string]int `json:"counts,omitempty"`
}
type CoverageMetric struct {
	Source      string `json:"source"`
	Field       string `json:"field"`
	Numerator   int    `json:"numerator"`
	Denominator int    `json:"denominator"`
	Ratio       string `json:"ratio"`
}
type DispositionClaim struct {
	Advisory         string   `json:"advisory"`
	Status           string   `json:"status"`
	BaselineStatuses []string `json:"baseline_statuses,omitempty"`
	Restart          string   `json:"restart"`
}
type Report struct {
	Schema              string             `json:"schema"`
	EngineVersion       string             `json:"engine_version"`
	SourceKind          string             `json:"source_kind"`
	SourceSchema        string             `json:"source_schema"`
	InputSHA256         string             `json:"input_sha256"`
	CollectedAt         string             `json:"collected_at"`
	Coverage            string             `json:"coverage"`
	Incident            string             `json:"incident"`
	UniqueRecords       int                `json:"unique_records"`
	Findings            []Finding          `json:"findings"`
	Sources             []CoverageSource   `json:"sources"`
	Catalog             map[string]string  `json:"catalog"`
	Applicability       string             `json:"applicability"`
	Change              string             `json:"change"`
	Restart             string             `json:"restart"`
	Verification        string             `json:"verification"`
	EventWindows        []string           `json:"event_windows,omitempty"`
	Metrics             []CoverageMetric   `json:"metrics,omitempty"`
	ApplicabilityClaims []string           `json:"applicability_claims,omitempty"`
	ChangeClaims        []string           `json:"change_claims,omitempty"`
	RestartClaims       []string           `json:"restart_claims,omitempty"`
	Dispositions        []DispositionClaim `json:"dispositions,omitempty"`
}
type obj = map[string]any

var safeID = regexp.MustCompile(`^[A-Za-z0-9]+(?:[-.][A-Za-z0-9]+)*$`)

func Import(path string) (Report, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return Report{}, e
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Report{}, errors.New("input is not a regular file")
	}
	f, e := os.Open(path)
	if e != nil {
		return Report{}, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(info, opened) {
		return Report{}, errors.New("input changed during open")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxInput+1))
	if e != nil {
		return Report{}, e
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
	r := Report{Schema: "advisory-report/v1alpha1", EngineVersion: "0.1.0", SourceKind: "iis_sentinel", SourceSchema: version, InputSHA256: hex.EncodeToString(sum[:]), CollectedAt: ct.Format(time.RFC3339Nano), Coverage: "unavailable", Incident: "undetermined", Findings: []Finding{}, Sources: []CoverageSource{}, Catalog: map[string]string{}, Applicability: "unknown", Change: "unknown", Restart: "unknown", Verification: "unknown"}
	add := func(f Finding, key string) {
		f.ID = fmt.Sprintf("finding-%06d", len(r.Findings)+1)
		r.Findings = append(r.Findings, f)
		_ = key
	}
	type dedup struct {
		indexes       []int
		classes, inds []string
	}
	seen := map[string]*dedup{}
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
			identity := family + "|" + file + "|" + fmt.Sprint(line)
			if file == "" || line == 0 {
				identity = fmt.Sprintf("%s|weak|%s|%d", family, ptr, i)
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
			if d := seen[identity]; d != nil {
				idx := d.indexes[0]
				r.Findings[idx].References = append(r.Findings[idx].References, Reference{p, refAlias(p)})
				r.Findings[idx].Classifications = unique(append(r.Findings[idx].Classifications, kind))
				if len(r.Findings[idx].Classifications) > 1 {
					r.Findings[idx].Warnings = append(r.Findings[idx].Warnings, "source_disagreement")
				}
				r.Findings[idx].Indicators = unique(append(r.Findings[idx].Indicators, ind...))
				continue
			}
			t := ""
			if s := str(m["EventTimeUtc"]); s != "" {
				if q, er := parseTime(s); er == nil {
					t = q.Format(time.RFC3339Nano)
				}
			}
			var lp *int
			if line > 0 {
				lp = &line
			}
			f := Finding{Family: family, Kind: kind, EventTime: t, Line: lp, Indicators: ind, Classifications: []string{kind}, IdentityStrength: identityStrength(file != "" && line > 0), References: []Reference{{p, "src-001"}}}
			if t == "" && str(m["EventTimeUtc"]) != "" {
				f.Warnings = []string{"invalid_event_timestamp"}
				r.Sources = append(r.Sources, CoverageSource{Source: family, Status: "partial", ReasonCodes: []string{"invalid_event_timestamp"}})
			}
			f.References[0].Alias = refAlias(p)
			add(f, identity)
			seen[identity] = &dedup{indexes: []int{len(r.Findings) - 1}}
		}
	}
	if comp, ok := root["CompromiseAssessment"].(map[string]any); ok {
		processWeb(arr(comp["Findings"]), "/CompromiseAssessment/Findings", "iis")
		if locs, ok := comp["Locations"].([]any); ok {
			for i, l := range locs {
				if m, ok := l.(map[string]any); ok {
					processWeb(arr(m["Findings"]), fmt.Sprintf("/CompromiseAssessment/Locations/%d/Findings", i), "iis")
					if c, ok := m["Coverage"].(map[string]any); ok {
						counts := map[string]int{}
						for _, key := range []string{"FilesDiscovered", "FilesCompleted", "FilesWithoutFieldsHeader", "RowsWithInvalidLayout", "RowsWithoutValidTimestamp", "RowsOutsideWindow", "RowsInWindow", "RowsWithoutRequestFields", "RowsWithUserAgent", "RowsWithClientIPAddress", "HeaderlessHTTPERRRows"} {
							if n := intVal(c[key]); n >= 0 {
								if _, present := c[key]; present {
									counts[snake(key)] = n
								}
							}
						}
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Status: "read_as_reported", Counts: counts})
					} else {
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Status: "partial", ReasonCodes: []string{"coverage_unavailable"}})
					}
					if m["Truncated"] == true {
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Status: "partial", ReasonCodes: []string{"source_truncated"}})
					}
					if len(arr(m["Errors"])) > 0 {
						r.Sources = append(r.Sources, CoverageSource{Source: "iis_web", Status: "partial", ReasonCodes: []string{"source_errors"}})
					}
				}
			}
		}
	}
	processWeb(arr(getObj(root, "HttpErrAssessment")["Findings"]), "/HttpErrAssessment/Findings", "httperr")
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
		}
		if len(reasons) > 0 {
			r.Sources = append(r.Sources, CoverageSource{Source: spec.name, Status: "partial", ReasonCodes: reasons})
		}
	}
	for i := range r.Findings {
		for j := i + 1; j < len(r.Findings); j++ {
			a, b := &r.Findings[i], &r.Findings[j]
			if a.Family != "iis" || b.Family != "iis" || a.EventTime != b.EventTime || a.Line == nil || b.Line == nil || *a.Line == *b.Line {
				continue
			}
			shared := false
			for _, x := range a.Indicators {
				for _, y := range b.Indicators {
					if x == y {
						shared = true
					}
				}
			}
			if shared {
				a.Warnings = unique(append(a.Warnings, "source_disagreement"))
				b.Warnings = unique(append(b.Warnings, "source_disagreement"))
			}
		}
	}
	we := getObj(root, "WindowsEventAssessment")
	mode := str(we["SourceMode"])
	if mode != "" {
		r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "read_as_reported"})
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
	aliasFor := func(key, prefix string) string {
		if alias, ok := sourceAliases[key]; ok {
			return alias
		}
		n := 0
		for k := range sourceAliases {
			if strings.HasPrefix(sourceAliases[k], prefix+"-") {
				n++
			}
		}
		alias := fmt.Sprintf("%s-%03d", prefix, n+1)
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
		aliasKey := "live|" + rawChannel
		aliasPrefix := "live-source"
		eventScope := "live"
		if archive != "" {
			eventScope = archive
			aliasKey = "archive|" + archive
			aliasPrefix = "archive"
		}
		key := eventScope + "|" + rawChannel + "|" + record
		if record == "" {
			key += fmt.Sprintf("|weak-%d", i)
		}
		kind := allowKind(str(m["Kind"]))
		t := ""
		if q, er := parseTime(str(m["EventTimeUtc"])); er == nil {
			t = q.Format(time.RFC3339Nano)
		}
		p := fmt.Sprintf("/WindowsEventAssessment/Findings/%d", i)
		alias := aliasFor(aliasKey, aliasPrefix)
		if idx, ok := eventIndexes[key]; ok {
			f := &r.Findings[idx]
			f.References = append(f.References, Reference{p, alias})
			f.Classifications = unique(append(f.Classifications, kind))
			if len(f.Classifications) > 1 {
				f.Warnings = unique(append(f.Warnings, "source_disagreement"))
			}
			continue
		}
		var eventID *int
		if m["EventId"] != nil {
			id := intVal(m["EventId"])
			eventID = &id
		}
		f := Finding{Family: "windows_event", Kind: kind, EventTime: t, RecordID: record, EventID: eventID, Channel: channel, IdentityStrength: identityStrength(archive != "" && record != "" && rawChannel != ""), Classifications: []string{kind}, References: []Reference{{p, alias}}}
		if t == "" && str(m["EventTimeUtc"]) != "" {
			f.Warnings = []string{"invalid_event_timestamp"}
			r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"invalid_event_timestamp"}})
		}
		add(f, key)
		eventIndexes[key] = len(r.Findings) - 1
	}
	for _, c := range arr(we["Coverage"]) {
		if m, ok := c.(map[string]any); ok {
			archive := str(m["ArchivePath"])
			aliasKey := "live|" + str(m["Channel"])
			aliasPrefix := "live-source"
			if archive != "" {
				aliasKey = "archive|" + archive
				aliasPrefix = "archive"
			}
			alias := aliasFor(aliasKey, aliasPrefix)
			counts := map[string]int{}
			for _, k := range []string{"EventsRead", "InvalidEvents", "EventsOutsideWindow", "EventsWithProcessLineage", "EventsWithoutProcessLineage", "EventsWithSHA256", "SysmonEventsWithoutSHA256"} {
				if _, exists := m[k]; exists {
					counts[snake(k)] = intVal(m[k])
				}
			}
			status := "partial"
			codes := []string{}
			switch str(m["Status"]) {
			case "Read", "NoMatchingEvents":
				status = "read_as_reported"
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
			}
			r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Scope: alias, Channel: allowChannel(str(m["Channel"])), Status: status, ReasonCodes: codes, Counts: counts})
			if m["Truncated"] == true {
				r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"source_truncated"}})
			}
			if str(m["Status"]) == "Unavailable" {
				r.Sources = append(r.Sources, CoverageSource{Source: "windows_events", Status: "partial", ReasonCodes: []string{"source_unavailable"}})
			}
		}
	}
	if files := arr(getObj(root, "FileEvidence")["Files"]); len(files) > 0 {
		r.Sources = append(r.Sources, CoverageSource{Source: "file_evidence", Status: "read_as_reported"})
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
				digest = ""
			}
			file := str(m["File"])
			if file == "" {
				file = str(m["Path"])
			}
			key := file + "|" + strings.ToLower(digest)
			p := fmt.Sprintf("/FileEvidence/Files/%d", i)
			alias := fmt.Sprintf("file-%03d", i+1)
			if file != "" && digest != "" {
				if idx, ok := fileIndexes[key]; ok {
					r.Findings[idx].References = append(r.Findings[idx].References, Reference{p, alias})
					continue
				}
			}
			add(Finding{Family: "file", Kind: "match", IdentityStrength: identityStrength(file != "" && digest != ""), FileSHA256: strings.ToLower(digest), Classifications: []string{"match"}, References: []Reference{{p, alias}}}, key)
			if file != "" && digest != "" {
				fileIndexes[key] = len(r.Findings) - 1
			}
		}
	}
	if http := getObj(root, "HttpErrAssessment"); len(http) > 0 {
		if c, ok := http["Coverage"].(map[string]any); ok {
			counts := map[string]int{}
			for _, k := range []string{"FilesDiscovered", "FilesCompleted", "FilesWithoutFieldsHeader", "RowsWithInvalidLayout", "RowsWithoutValidTimestamp", "RowsOutsideWindow", "RowsInWindow", "RowsWithoutRequestFields", "RowsWithUserAgent", "RowsWithClientIPAddress", "HeaderlessHTTPERRRows"} {
				if _, exists := c[k]; exists {
					counts[snake(k)] = intVal(c[k])
				}
			}
			r.Sources = append(r.Sources, CoverageSource{Source: "httperr", Status: "read_as_reported", Counts: counts})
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
		if r.Restart != "unknown" {
			r.RestartClaims = append(r.RestartClaims, r.Restart)
		}
		if a, ok := pc["Applicability"].(map[string]any); ok {
			r.Applicability = allowEnum(str(a["ApplicabilityStatus"]), "applicable", "notapplicable", "unknown", "inconclusive")
			for _, claim := range arr(a["Checks"]) {
				if cm, ok := claim.(map[string]any); ok {
					r.ApplicabilityClaims = append(r.ApplicabilityClaims, allowEnum(str(cm["Status"]), "baselineobserved", "applicable", "notapplicable", "unknown", "inconclusive"))
				}
			}
			if arr(a["Checks"]) != nil {
				r.Sources = append(r.Sources, CoverageSource{Source: "applicability", Status: "read_as_reported", Counts: map[string]int{"checks": len(arr(a["Checks"]))}})
			}
		}
	}
	if rs := getObj(root, "RestartEvidence"); len(rs) > 0 {
		r.Restart = allowEnum(str(rs["Status"]), "pending", "notrequired", "unknown", "required", "observed", "notobservedafterinstallation", "bootobservedafterinstallation")
		if r.Restart != "unknown" {
			r.RestartClaims = append(r.RestartClaims, r.Restart)
		}
		if claim := allowEnum(str(rs["PendingRebootStatus"]), "pending", "notrequired", "unknown", "required"); claim != "unknown" {
			r.RestartClaims = append(r.RestartClaims, claim)
		}
	}
	if dispositions, ok := root["RemediationDispositions"].([]any); ok {
		for _, v := range dispositions {
			if m, ok := v.(map[string]any); ok {
				r.Change = allowEnum(str(m["RemediationStatus"]), "unknown", "notstarted", "planned", "completed", "failed", "partial", "baselineobserved")
				if r.Change != "unknown" {
					r.ChangeClaims = append(r.ChangeClaims, r.Change)
				}
				advisory := ""
				if regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]+$`).MatchString(str(m["CVE"])) {
					advisory = str(m["CVE"])
				}
				baseline := []string{}
				for _, b := range arr(m["BaselineEvidence"]) {
					if bm, ok := b.(map[string]any); ok {
						baseline = append(baseline, allowEnum(str(bm["Status"]), "baselineobserved", "baselinenotobserved", "unknown", "applicable", "notapplicable"))
					}
				}
				r.Dispositions = append(r.Dispositions, DispositionClaim{Advisory: advisory, Status: r.Change, BaselineStatuses: unique(baseline), Restart: allowEnum(str(m["RebootStatus"]), "pending", "notrequired", "unknown", "required")})
			}
		}
	}
	r.ApplicabilityClaims = unique(r.ApplicabilityClaims)
	r.ChangeClaims = unique(r.ChangeClaims)
	r.RestartClaims = unique(r.RestartClaims)
	if disp, ok := root["IncidentDisposition"].(map[string]any); ok && str(disp["Status"]) == "InvestigationRequired" {
		r.Incident = "review_required"
	}
	if len(r.Findings) > 0 {
		r.Incident = "review_required"
	}
	if len(r.Findings) > 0 {
		r.Coverage = "read_as_reported"
	}
	if version == "1.5" && len(r.Findings) > 0 {
		r.Coverage = "partial"
		r.Sources = append(r.Sources, CoverageSource{Source: "iis", Status: "partial", ReasonCodes: []string{"historical_retention_unknown"}})
	}
	for _, s := range r.Sources {
		if d, ok := s.Counts["rows_in_window"]; ok {
			for key, n := range s.Counts {
				if strings.HasPrefix(key, "rows_with_") {
					r.Metrics = append(r.Metrics, CoverageMetric{Source: s.Source, Field: strings.TrimPrefix(key, "rows_with_"), Numerator: n, Denominator: d, Ratio: ratio(n, d)})
				}
			}
		}
	}
	sort.Slice(r.Metrics, func(i, j int) bool {
		if r.Metrics[i].Source != r.Metrics[j].Source {
			return r.Metrics[i].Source < r.Metrics[j].Source
		}
		return r.Metrics[i].Field < r.Metrics[j].Field
	})
	for _, source := range r.Sources {
		if source.Status == "partial" {
			r.Coverage = "partial"
		}
	}
	if len(r.Findings) == 0 {
		r.Coverage = "unavailable"
	}
	r.UniqueRecords = len(r.Findings)
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.EventTime != b.EventTime {
			return a.EventTime < b.EventTime
		}
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		return a.ID < b.ID
	})
	return r, nil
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
			if e := checkFields(obj(x.(map[string]any)), webFields); e != nil {
				return e
			}
		}
		if c := getObj(lm, "Coverage"); c != nil {
			for _, k := range []string{"RowsInWindow", "RowsWithClientIPAddress", "RowsWithUserAgent", "RowsWithInvalidLayout", "RowsWithoutValidTimestamp", "FilesDiscovered", "FilesCompleted"} {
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
	}
	if http := getObj(root, "HttpErrAssessment"); http != nil {
		if c := getObj(http, "Coverage"); c != nil {
			for _, k := range []string{"FilesDiscovered", "FilesCompleted", "FilesWithoutFieldsHeader", "RowsWithInvalidLayout", "RowsWithoutValidTimestamp", "RowsOutsideWindow", "RowsInWindow", "RowsWithoutRequestFields", "RowsWithUserAgent", "RowsWithClientIPAddress", "HeaderlessHTTPERRRows"} {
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
	if safeID.MatchString(s) {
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

var page = template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';"><title>CaseLantern advisory report</title><style>body{font:16px system-ui;max-width:960px;margin:auto;padding:1rem;color:#18212b}table{border-collapse:collapse;width:100%;overflow-wrap:anywhere;margin:0 0 1.5rem}th,td{border:1px solid #899;padding:.5rem;text-align:left}h1,h2{line-height:1.2}@media print{body{max-width:none}}</style></head><body><h1>CaseLantern advisory report</h1><h2>Investigation status: {{.Incident}}</h2><p>Coverage: {{.Coverage}} · Unique records: {{.UniqueRecords}}</p><h2>Coverage gaps and next steps</h2><p>Historical retention and active remediation verification are unknown. Review source material and corroborate leads independently.</p><h3>Coverage by source</h3><table><thead><tr><th>Source</th><th>Scope</th><th>Channel</th><th>Status</th><th>Reason codes</th><th>Counts</th></tr></thead><tbody>{{range .Sources}}<tr><td>{{.Source}}</td><td>{{.Scope}}</td><td>{{.Channel}}</td><td>{{.Status}}</td><td>{{range .ReasonCodes}}{{.}} {{end}}</td><td>{{range $key,$value := .Counts}}{{$key}}: {{$value}} {{end}}</td></tr>{{end}}</tbody></table><h3>Field coverage</h3><table><thead><tr><th>Source</th><th>Field</th><th>Count</th><th>Coverage ratio</th></tr></thead><tbody>{{range .Metrics}}<tr><td>{{.Source}}</td><td>{{.Field}}</td><td>{{.Numerator}} / {{.Denominator}}</td><td>{{.Ratio}}</td></tr>{{end}}</tbody></table><h2>Timeline and source references</h2><table><thead><tr><th>Time (UTC)</th><th>Family</th><th>Classification</th><th>Record ID</th><th>References</th></tr></thead><tbody>{{range .Findings}}<tr><td>{{.EventTime}}</td><td>{{.Family}}</td><td>{{range .Classifications}}{{.}} {{end}}</td><td>{{.RecordID}}</td><td>{{range .References}}{{.Pointer}} {{end}}</td></tr>{{end}}</tbody></table><h2>Servicing, restart, and verification</h2><p>Applicability: {{.Applicability}} · Change claim: {{.Change}} · Restart: {{.Restart}} · Verification: {{.Verification}}</p><table><thead><tr><th>Advisory</th><th>Imported remediation status</th><th>Baseline statuses</th><th>Restart claim</th></tr></thead><tbody>{{range .Dispositions}}<tr><td>{{.Advisory}}</td><td>{{.Status}}</td><td>{{range .BaselineStatuses}}{{.}} {{end}}</td><td>{{.Restart}}</td></tr>{{end}}</tbody></table>{{if .EventWindows}}<h2>Event windows</h2><ul>{{range .EventWindows}}<li>{{.}}</li>{{end}}</ul>{{end}}</body></html>`))

func Write(dir string, r Report) error {
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return e
	}
	if e = exclusive(filepath.Join(dir, "report.json"), append(b, '\n')); e != nil {
		return e
	}
	var h bytes.Buffer
	if e = page.Execute(&h, r); e != nil {
		return e
	}
	return exclusive(filepath.Join(dir, "report.html"), h.Bytes())
}
func exclusive(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
