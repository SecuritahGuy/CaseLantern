package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFixtures(t *testing.T) {
	expectedBytes, e := os.ReadFile("../../reference/iis/expected.json")
	if e != nil {
		t.Fatal(e)
	}
	var expected map[string]struct {
		Digest string `json:"input_sha256"`
	}
	if e = json.Unmarshal(expectedBytes, &expected); e != nil {
		t.Fatal(e)
	}
	cases := map[string]struct {
		n                  int
		coverage, incident string
		reject             bool
	}{
		"full.json": {1, "partial", "review_required", false}, "archives.json": {2, "read_as_reported", "review_required", false}, "empty.json": {0, "unavailable", "undetermined", false}, "disagreement.json": {2, "partial", "review_required", false}, "truncated.json": {2, "partial", "review_required", false}, "unknown.json": {0, "", "", true}, "duplicate.json": {0, "", "", true},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			r, e := Import(filepath.Join("..", "..", "reference", "iis", name))
			if want.reject {
				if e == nil {
					t.Fatal("expected rejection")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if r.InputSHA256 != expected[name].Digest {
				t.Fatalf("digest %s != expected %s", r.InputSHA256, expected[name].Digest)
			}
			if r.UniqueRecords != want.n || r.Coverage != want.coverage || r.Incident != want.incident {
				t.Fatalf("got records=%d coverage=%s incident=%s", r.UniqueRecords, r.Coverage, r.Incident)
			}
			switch name {
			case "full.json":
				if len(r.Findings) != 1 || len(r.Findings[0].References) != 2 {
					t.Fatal("duplicate IIS source copy was not reconciled")
				}
			case "archives.json":
				if r.Findings[0].RecordID != "9007199254740993" || r.Findings[0].References[0].Alias == r.Findings[1].References[0].Alias {
					t.Fatal("event IDs or archive identities were not preserved")
				}
				if r.Applicability != "unknown" || r.Restart != "unknown" {
					t.Fatal("host or servicing facts were inferred")
				}
			case "disagreement.json":
				found := false
				for _, f := range r.Findings {
					for _, w := range f.Warnings {
						if w == "source_disagreement" {
							found = true
						}
					}
				}
				if !found {
					t.Fatal("source disagreement was not surfaced")
				}
			case "truncated.json":
				found := false
				for _, s := range r.Sources {
					for _, c := range s.ReasonCodes {
						if c == "source_truncated" {
							found = true
						}
					}
				}
				if !found {
					t.Fatal("source truncation was not surfaced")
				}
			}
			b, _ := os.ReadFile(filepath.Join("..", "..", "reference", "iis", name))
			if strings.Contains(string(b), "PRIVATE_FIXTURE_DO_NOT_EXPORT") {
				out := filepath.Join(t.TempDir(), "out")
				_ = os.Mkdir(out, 0700)
				if e = Write(out, r); e != nil {
					t.Fatal(e)
				}
				for _, f := range []string{"report.json", "report.html"} {
					v, _ := os.ReadFile(filepath.Join(out, f))
					if strings.Contains(string(v), "PRIVATE_FIXTURE_DO_NOT_EXPORT") {
						t.Fatalf("secret exported in %s", f)
					}
					if strings.Contains(string(v), "<script>") || strings.Contains(string(v), "C:\\\\PRIVATE") || strings.Contains(string(v), "example.invalid") {
						t.Fatalf("untrusted source text exported in %s", f)
					}
				}
			}
		})
	}
}
func TestGoldenReport(t *testing.T) {
	r, e := Import("../../reference/iis/full.json")
	if e != nil {
		t.Fatal(e)
	}
	got, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	got = append(got, '\n')
	want, e := os.ReadFile("../../docs/sample-report.json")
	if e != nil {
		t.Fatal(e)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Fatal("sample report differs from deterministic golden output")
	}
}
func TestExactEventID(t *testing.T) {
	r, e := Import("../../reference/iis/archives.json")
	if e != nil {
		t.Fatal(e)
	}
	if r.Findings[0].RecordID != "9007199254740993" && r.Findings[1].RecordID != "9007199254740993" {
		t.Fatal("integer not preserved")
	}
}
func TestRequiredNegativeInputs(t *testing.T) {
	base, e := os.ReadFile("../../reference/iis/full.json")
	if e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string][]byte{
		"invalid timestamp": []byte(strings.Replace(string(base), "2026-12-16T04:00:10.0000000Z", "not-a-time", 1)),
		"wrong line type":   []byte(strings.Replace(string(base), `"Line": 5`, `"Line": "5"`, 1)),
		"case conflict":     []byte(strings.Replace(string(base), `"SchemaVersion": "1.5"`, `"SchemaVersion": "1.5", "schemaversion":"1.5"`, 1)),
		"invalid utf8":      append(append([]byte(nil), base...), 0xff),
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "in.json")
			if e := os.WriteFile(p, data, 0600); e != nil {
				t.Fatal(e)
			}
			if _, e := Import(p); e == nil {
				t.Fatal("accepted malformed input")
			}
		})
	}
	deep := []byte(`{"x":` + strings.Repeat("[", 65) + `0` + strings.Repeat("]", 65) + `}`)
	if e = limits(deep); e == nil {
		t.Fatal("accepted nesting above limit")
	}
	tooMany := []byte(`{"Findings":[` + strings.TrimSuffix(strings.Repeat("null,", 100001), ",") + `]}`)
	if e = limits(tooMany); e == nil {
		t.Fatal("accepted finding count above limit")
	}
	oversize := filepath.Join(t.TempDir(), "large.json")
	if e = os.WriteFile(oversize, bytes.Repeat([]byte(" "), maxInput+1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = Import(oversize); e == nil {
		t.Fatal("accepted oversized source")
	}
}
func TestBOMHashAndUntrustedAllowedField(t *testing.T) {
	b, e := os.ReadFile("../../reference/iis/full.json")
	if e != nil {
		t.Fatal(e)
	}
	b = append([]byte{0xef, 0xbb, 0xbf}, b...)
	p := filepath.Join(t.TempDir(), "bom.json")
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Import(p)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(b)
	if r.InputSHA256 != fmt.Sprintf("%x", sum) {
		t.Fatal("BOM was not included in source digest")
	}
	var userAgent *CoverageMetric
	for i := range r.Metrics {
		if r.Metrics[i].Field == "user_agent" {
			userAgent = &r.Metrics[i]
		}
	}
	if userAgent == nil || userAgent.Numerator != 3 || userAgent.Denominator != 6 {
		t.Fatalf("unexpected user agent coverage: %+v", r.Metrics)
	}
	mut := strings.Replace(string(b), "ReportedIndicator", "PRIVATE_FIXTURE_DO_NOT_EXPORT", 1)
	p2 := filepath.Join(t.TempDir(), "unsafe.json")
	_ = os.WriteFile(p2, []byte(mut), 0600)
	r, e = Import(p2)
	if e != nil {
		t.Fatal(e)
	}
	out := t.TempDir()
	if e = Write(out, r); e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"report.json", "report.html"} {
		v, _ := os.ReadFile(filepath.Join(out, n))
		if strings.Contains(string(v), "PRIVATE_FIXTURE_DO_NOT_EXPORT") {
			t.Fatalf("untrusted enum leaked to %s", n)
		}
	}
}
func TestHTTPERRAndFileOnlyLeads(t *testing.T) {
	raw := `{"SchemaVersion":"1.5","CollectedAtUtc":"2026-12-16T04:00:10Z","CompromiseAssessment":{},"WindowsEventAssessment":{"SourceMode":"Live"},"HttpErrAssessment":{"Findings":[{"File":"C:\\secret","Line":9,"Kind":"ReportedIndicator","EventTimeUtc":"2026-12-16T01:00:00Z","Indicator":{"Id":"training-peer"}}]},"FileEvidence":{"Files":[{"Path":"C:\\secret","IndicatorStatus":"Match","Sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}}`
	p := filepath.Join(t.TempDir(), "input.json")
	if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Import(p)
	if e != nil {
		t.Fatal(e)
	}
	if r.UniqueRecords != 2 || r.Coverage != "partial" || r.Incident != "review_required" {
		t.Fatalf("unexpected report: %+v", r)
	}
	for _, f := range r.Findings {
		if f.Family == "file" && f.FileSHA256 == "" {
			t.Fatal("reported file digest not retained")
		}
	}
}

func TestMissingWebIdentityStaysWeak(t *testing.T) {
	raw := `{"SchemaVersion":"1.5","CollectedAtUtc":"2026-12-16T04:00:10Z","CompromiseAssessment":{"Findings":[{"File":null,"Line":null,"EventTimeUtc":null,"Kind":null}]},"WindowsEventAssessment":{}}`
	p := filepath.Join(t.TempDir(), "nullable.json")
	if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Import(p)
	if e != nil {
		t.Fatal(e)
	}
	if r.UniqueRecords != 1 || r.Findings[0].IdentityStrength != "weak" || len(r.Findings[0].References) != 1 {
		t.Fatalf("bad weak identity handling: %+v", r.Findings)
	}
}

func TestUpstreamShapedProjection(t *testing.T) {
	r, e := Import("../../reference/iis/upstream-shaped.json")
	if e != nil {
		t.Fatal(e)
	}
	expectedBytes, e := os.ReadFile("../../reference/iis/expected.json")
	if e != nil {
		t.Fatal(e)
	}
	var expected map[string]struct {
		Digest string `json:"input_sha256"`
	}
	if e = json.Unmarshal(expectedBytes, &expected); e != nil {
		t.Fatal(e)
	}
	if r.InputSHA256 != expected["upstream-shaped.json"].Digest {
		t.Fatal("source-shaped fixture digest differs from independent expected data")
	}
	if r.UniqueRecords != 4 || r.Coverage != "partial" || r.Incident != "review_required" {
		t.Fatalf("unexpected upstream-shaped result: count=%d coverage=%s incident=%s", r.UniqueRecords, r.Coverage, r.Incident)
	}
	webCopies := false
	for _, f := range r.Findings {
		if f.Family == "iis" && len(f.References) == 2 {
			webCopies = true
		}
	}
	if !webCopies {
		t.Fatal("aggregate/location copies were not merged")
	}
	var ua, event, file bool
	for _, m := range r.Metrics {
		if m.Source == "iis_web" && m.Field == "user_agent" && m.Numerator == 3 && m.Denominator == 6 && m.Ratio == "3/6 (50%)" {
			ua = true
		}
	}
	for _, f := range r.Findings {
		if f.Family == "windows_event" {
			event = f.RecordID == "9007199254740993" && f.EventID != nil && *f.EventID == 4688 && f.IdentityStrength == "strong"
		}
		if f.Family == "file" {
			file = f.FileSHA256 == strings.Repeat("a", 64) && f.Indicators[0] == "training-hash"
		}
	}
	if !ua || !event || !file {
		t.Fatalf("missing source-shaped field mapping: ua=%t event=%t file=%t", ua, event, file)
	}
	if r.Change != "unknown" || r.Restart != "pending" || r.Verification != "unknown" || len(r.Dispositions) != 1 || r.Dispositions[0].Advisory != "CVE-2026-142748" || r.Dispositions[0].Reference.Pointer != "/RemediationDispositions/0" {
		t.Fatal("source disposition/restart claims were not preserved")
	}
	if len(r.ApplicabilityClaims) == 0 || r.ApplicabilityClaims[0].Reference.Pointer != "/PatchCompliance/Applicability/ApplicabilityStatus" || len(r.RestartClaims) == 0 {
		t.Fatal("source claim pointers were not preserved")
	}
	out := t.TempDir()
	if e = Write(out, r); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"report.json", "report.html"} {
		b, e := os.ReadFile(filepath.Join(out, name))
		if e != nil {
			t.Fatal(e)
		}
		if strings.Contains(string(b), "PRIVATE_FIXTURE_DO_NOT_EXPORT") || strings.Contains(string(b), "C:\\\\training") || strings.Contains(string(b), "<script>") {
			t.Fatalf("untrusted input leaked to %s", name)
		}
	}
}

func TestDuplicateRepresentationsRetainConflictingFields(t *testing.T) {
	cases := []struct{ name, raw, family string }{
		{"web", `{"SchemaVersion":"1.5","CollectedAtUtc":"2026-12-16T04:00:10Z","CompromiseAssessment":{"Findings":[{"File":"/training/a.log","Line":7,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"ReportedIndicator","Indicator":{"Id":"training-a"}}],"Locations":[{"Findings":[{"File":"/training/a.log","Line":7,"EventTimeUtc":"2026-12-16T02:00:00Z","Kind":"BehavioralLead","Indicator":{"Id":"training-b"}}]}]},"WindowsEventAssessment":{"SourceMode":"Live","Coverage":[]}}`, "iis"},
		{"event", `{"SchemaVersion":"1.0","CollectedAtUtc":"2026-12-16T04:00:10Z","WindowsEventAssessment":{"SourceMode":"PreservedEVTX","Coverage":[{"ArchivePath":"/training/a.evtx","Status":"Read","EventsRead":2,"Truncated":false}],"Findings":[{"ArchivePath":"/training/a.evtx","Channel":"Security","EventId":4688,"RecordId":7,"EventTimeUtc":"2026-12-16T01:00:00Z","Kind":"BehavioralLead"},{"ArchivePath":"/training/a.evtx","Channel":"Security","EventId":1,"RecordId":7,"EventTimeUtc":"2026-12-16T02:00:00Z","Kind":"ReportedIndicator","Indicator":{"Id":"training-b"}}]}}`, "windows_event"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "in.json")
			if e := os.WriteFile(p, []byte(tc.raw), 0600); e != nil {
				t.Fatal(e)
			}
			r, e := Import(p)
			if e != nil {
				t.Fatal(e)
			}
			var got *Finding
			for i := range r.Findings {
				if r.Findings[i].Family == tc.family {
					got = &r.Findings[i]
				}
			}
			if got == nil || len(got.References) != 2 || len(got.EventTimeClaims) != 2 || !contains(got.Warnings, "source_disagreement") {
				t.Fatalf("conflicting record fields lost: %+v", got)
			}
			if tc.name == "event" && (len(got.EventIDClaims) != 2 || len(got.Indicators) != 1) {
				t.Fatalf("event claims were not unioned: %+v", got)
			}
		})
	}
}

func TestNullCoverageIsNotZero(t *testing.T) {
	raw, e := os.ReadFile("../../reference/iis/full.json")
	if e != nil {
		t.Fatal(e)
	}
	mut := strings.Replace(string(raw), `"RowsWithUserAgent": 3`, `"RowsWithUserAgent": null`, 1)
	p := filepath.Join(t.TempDir(), "null-count.json")
	if e = os.WriteFile(p, []byte(mut), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Import(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range r.Sources {
		if s.Source == "iis_web" {
			if s.Status != "partial" {
				t.Fatal("null coverage was reported as complete")
			}
			if _, ok := s.Counts["rows_with_user_agent"]; ok {
				t.Fatal("null coverage was converted to zero")
			}
		}
	}
	for _, m := range r.Metrics {
		if m.Field == "user_agent" {
			t.Fatal("null coverage produced a zero-valued ratio")
		}
	}
}
func TestDecoderRejectsDepthAndTrailing(t *testing.T) {
	if duplicates([]byte(`{"a":1} {}`)) == nil {
		t.Fatal("trailing accepted")
	}
	if duplicates([]byte(`{"a":{"x":1,"x":2}}`)) == nil {
		t.Fatal("duplicate accepted")
	}
}

func FuzzDecoder(f *testing.F) {
	f.Add([]byte(`{"SchemaVersion":"1.0","CollectedAtUtc":"2026-12-16T00:00:00Z","WindowsEventAssessment":{"SourceMode":"PreservedEVTX","Findings":[]}}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := filepath.Join(t.TempDir(), "input.json")
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		_, _ = Import(p)
	})
}
