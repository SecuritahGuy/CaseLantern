package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func importMutated(t *testing.T, source string, mutate func(obj)) Report {
	t.Helper()
	b, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var root obj
	if err := dec.Decode(&root); err != nil {
		t.Fatal(err)
	}
	mutate(root)
	encoded, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Import(path)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCoverageIsIndependentFromIncidentFindings(t *testing.T) {
	archives := "../../reference/iis/archives.json"
	withoutFindings := importMutated(t, archives, func(root obj) {
		we := getObj(root, "WindowsEventAssessment")
		we["Findings"] = []any{}
	})
	if withoutFindings.UniqueRecords != 0 || withoutFindings.Coverage != "read_as_reported" || withoutFindings.Incident != "undetermined" {
		t.Fatalf("successful archive reads with no leads: records=%d coverage=%s incident=%s", withoutFindings.UniqueRecords, withoutFindings.Coverage, withoutFindings.Incident)
	}
	truncated := importMutated(t, archives, func(root obj) {
		we := getObj(root, "WindowsEventAssessment")
		we["Findings"] = []any{}
		coverage := arr(we["Coverage"])
		coverage[0].(map[string]any)["Truncated"] = true
	})
	if truncated.UniqueRecords != 0 || truncated.Coverage != "partial" || truncated.Incident != "undetermined" {
		t.Fatalf("truncated empty archive: records=%d coverage=%s incident=%s", truncated.UniqueRecords, truncated.Coverage, truncated.Incident)
	}
	plain := importMutated(t, archives, func(root obj) {
		we := getObj(root, "WindowsEventAssessment")
		we["Findings"] = []any{}
	})
	withLead := importMutated(t, archives, func(root obj) {
		we := getObj(root, "WindowsEventAssessment")
		findings := arr(we["Findings"])
		we["Findings"] = findings[:1]
	})
	if plain.Coverage != withLead.Coverage || withLead.Incident != "review_required" {
		t.Fatalf("a lead changed coverage or failed to change incident: no-lead=%+v lead=%+v", plain, withLead)
	}
	// The existing zero-event, unavailable-catalog fixture keeps its established result.
	empty, err := Import("../../reference/iis/empty.json")
	if err != nil {
		t.Fatal(err)
	}
	if empty.Coverage != "unavailable" || empty.Incident != "undetermined" {
		t.Fatalf("empty fixture outcome changed: coverage=%s incident=%s", empty.Coverage, empty.Incident)
	}
}

func TestEventCoverageCannotInferMissingCountsOrSourceMode(t *testing.T) {
	r := importMutated(t, "../../reference/iis/archives.json", func(root obj) {
		we := getObj(root, "WindowsEventAssessment")
		we["Findings"] = []any{}
		we["Coverage"].([]any)[0].(map[string]any)["EventsRead"] = nil
	})
	var found bool
	for _, source := range r.Sources {
		if source.Source == "windows_events" && source.Scope != "" && source.Status == "partial" {
			found = true
			if source.Status != "partial" {
				t.Fatalf("missing EventsRead treated as successful: %+v", source)
			}
			if _, present := source.Counts["events_read"]; present {
				t.Fatal("missing EventsRead was converted to zero")
			}
		}
	}
	if !found {
		t.Fatalf("archive source outcome missing: %+v", r.Sources)
	}
	if r.Coverage != "partial" {
		t.Fatalf("missing EventsRead did not make observed archive coverage partial: %s", r.Coverage)
	}
	modeOnly := importMutated(t, "../../reference/iis/archives.json", func(root obj) {
		we := getObj(root, "WindowsEventAssessment")
		we["Coverage"] = []any{}
		we["Findings"] = []any{}
		root["IndicatorCatalog"] = map[string]any{"Status": "Loaded"}
	})
	if modeOnly.Coverage != "unavailable" {
		t.Fatalf("source mode or catalog was mistaken for usable evidence: %s", modeOnly.Coverage)
	}
}

func TestWebMetricsRemainScopedAndUseEachObservedDenominator(t *testing.T) {
	coverage := func(rows, agents int) map[string]any {
		return map[string]any{
			"FilesDiscovered": 1, "FilesCompleted": 1, "FilesWithoutFieldsHeader": 0,
			"RowsWithInvalidLayout": 0, "RowsWithoutValidTimestamp": 0, "RowsOutsideWindow": 0,
			"RowsInWindow": rows, "RowsWithoutRequestFields": 0, "RowsWithUserAgent": agents,
			"RowsWithClientIPAddress": rows, "HeaderlessHTTPERRRows": 0,
		}
	}
	raw := `{"SchemaVersion":"1.5","CollectedAtUtc":"2026-12-16T04:00:10Z","CompromiseAssessment":{"Findings":[],"Locations":[{"Findings":[],"Coverage":` + mustJSON(coverage(6, 3)) + `,"Truncated":false,"Errors":[]},{"Findings":[],"Coverage":` + mustJSON(coverage(2, 1)) + `,"Truncated":false,"Errors":[]}]},"WindowsEventAssessment":{"SourceMode":"Live","Coverage":[]}}`
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Import(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Metrics) != 4 {
		t.Fatalf("expected two fields per location scope, got %+v", r.Metrics)
	}
	want := map[string]string{"iis-location-001/user_agent": "3/6 (50%)", "iis-location-002/user_agent": "1/2 (50%)"}
	for _, metric := range r.Metrics {
		if metric.Field == "user_agent" {
			key := metric.Scope + "/" + metric.Field
			if metric.Ratio != want[key] {
				t.Fatalf("wrong scoped ratio for %s: %+v", key, metric)
			}
			delete(want, key)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing scoped user-agent metrics: %v", want)
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestInvestigationRequirementSurvivesEmptyFindings(t *testing.T) {
	r := importMutated(t, "../../reference/iis/archives.json", func(root obj) {
		getObj(root, "WindowsEventAssessment")["Findings"] = []any{}
		root["IncidentDisposition"] = map[string]any{"Status": "InvestigationRequired"}
	})
	if r.UniqueRecords != 0 || r.Incident != "review_required" || r.Coverage != "read_as_reported" {
		t.Fatalf("upstream requirement lost or affected coverage: records=%d incident=%s coverage=%s", r.UniqueRecords, r.Incident, r.Coverage)
	}
}

func TestWebDifferentLinesWithSameTimeAndIndicatorAreNotConflicts(t *testing.T) {
	raw := `{"SchemaVersion":"1.5","CollectedAtUtc":"2026-12-16T04:00:10Z","CompromiseAssessment":{"Findings":[{"File":"C:\\inetpub\\u.log","Line":7,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"ReportedIndicator","Indicator":{"Id":"training-peer"}},{"File":"C:\\inetpub\\u.log","Line":9,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"ReportedIndicator","Indicator":{"Id":"training-peer"}}],"Locations":[{"Findings":[{"File":"C:\\inetpub\\u.log","Line":7,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"ReportedIndicator","Indicator":{"Id":"training-peer"}},{"File":"C:\\inetpub\\u.log","Line":9,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"ReportedIndicator","Indicator":{"Id":"training-peer"}}]}]},"WindowsEventAssessment":{"SourceMode":"Live","Coverage":[]}}`
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Import(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.UniqueRecords != 2 {
		t.Fatalf("different complete line identities were merged: %+v", r.Findings)
	}
	for _, finding := range r.Findings {
		if contains(finding.Warnings, "source_disagreement") {
			t.Fatalf("matching claims across different valid lines flagged as a conflict: %+v", finding)
		}
	}
}

func TestPreservedEventsWithIncompleteIdentityStaySeparate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields string
	}{
		{"missing archive", `"Channel":"Security"`},
		{"missing channel", `"ArchivePath":"C:\\\\logs\\\\a.evtx"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"SchemaVersion":"1.0","CollectedAtUtc":"2026-12-16T04:00:10Z","WindowsEventAssessment":{"SourceMode":"PreservedEVTX","Coverage":[],"Findings":[{%s,"RecordId":7,"EventId":4688,"Kind":"BehavioralLead"},{%s,"RecordId":7,"EventId":4688,"Kind":"BehavioralLead"}]}}`, tc.fields, tc.fields)
			path := filepath.Join(t.TempDir(), "input.json")
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			r, err := Import(path)
			if err != nil {
				t.Fatal(err)
			}
			if r.UniqueRecords != 2 {
				t.Fatalf("incomplete event identities were merged: %+v", r.Findings)
			}
			for _, finding := range r.Findings {
				if finding.IdentityStrength != "weak" || strings.HasPrefix(finding.References[0].Alias, "live-source-") {
					t.Fatalf("incomplete preserved identity was made strong or live: %+v", finding)
				}
			}
		})
	}
}

func TestReportEventOrderUsesInstantsAndHTMLShowsClaims(t *testing.T) {
	raw := `{"SchemaVersion":"1.0","CollectedAtUtc":"2026-12-16T04:00:10Z","WindowsEventAssessment":{"SourceMode":"PreservedEVTX","Coverage":[{"ArchivePath":"a.evtx","Channel":"Security","Status":"Read","EventsRead":2,"Truncated":false}],"Findings":[{"ArchivePath":"a.evtx","Channel":"Security","RecordId":2,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"BehavioralLead"},{"ArchivePath":"a.evtx","Channel":"Security","RecordId":1,"EventTimeUtc":"2026-12-16T01:00:00.500Z","Kind":"BehavioralLead"}]}}`
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Import(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 || r.Findings[0].RecordID != "2" || r.Findings[1].RecordID != "1" {
		t.Fatalf("event instants sorted lexically rather than chronologically: %+v", r.Findings)
	}
	conflict := importMutated(t, "../../reference/iis/upstream-shaped.json", func(root obj) {
		findings := getObj(root, "CompromiseAssessment")["Findings"].([]any)
		findings[0].(map[string]any)["EventTimeUtc"] = "2026-12-16T01:00:00Z"
		loc := getObj(root, "CompromiseAssessment")["Locations"].([]any)[0].(map[string]any)
		locFindings := loc["Findings"].([]any)
		locFindings[0].(map[string]any)["EventTimeUtc"] = "2026-12-16T02:00:00Z"
	})
	out := t.TempDir()
	if err := Write(out, conflict); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(filepath.Join(out, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"source_disagreement", "2026-12-16T01:00:00Z", "2026-12-16T02:00:00Z"} {
		if !strings.Contains(string(html), want) {
			t.Fatalf("HTML omitted material claim %q", want)
		}
	}
}

func TestWritePreservesUnownedFilesOnPartialFailure(t *testing.T) {
	r, err := Import("../../reference/iis/archives.json")
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	marker := filepath.Join(out, "report.html")
	if err := os.WriteFile(marker, []byte("keep-existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Write(out, r); err == nil {
		t.Fatal("expected exclusive HTML output conflict")
	}
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != "keep-existing" {
		t.Fatal("existing HTML marker was removed or changed")
	}
	if _, err := os.Stat(filepath.Join(out, "report.json")); !os.IsNotExist(err) {
		t.Fatal("partial JSON report remained after HTML conflict")
	}
}

func TestImportClassifiesFilesystemErrors(t *testing.T) {
	_, err := Import(filepath.Join(t.TempDir(), "missing.json"))
	if !IsInputIOError(err) {
		t.Fatalf("input filesystem failure was not typed as I/O: %T %v", err, err)
	}
}

func BenchmarkImportWebFindings(b *testing.B) {
	for _, count := range []int{1000, 5000, 10000} {
		b.Run(fmt.Sprintf("records_%d", count), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "input.json")
			var source strings.Builder
			fmt.Fprintf(&source, `{"SchemaVersion":"1.5","CollectedAtUtc":"2026-12-16T04:00:10Z","CompromiseAssessment":{"Findings":[`)
			for i := 0; i < count; i++ {
				if i > 0 {
					source.WriteByte(',')
				}
				fmt.Fprintf(&source, `{"File":"C:\\\\inetpub\\\\u.log","Line":%d,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"ReportedIndicator","Indicator":{"Id":"indicator-%d"}}`, i+1, i)
			}
			source.WriteString(`],"Locations":[]},"WindowsEventAssessment":{"SourceMode":"Live","Coverage":[]}}`)
			if err := os.WriteFile(path, []byte(source.String()), 0600); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(source.Len()))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := Import(path); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
