package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/report"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

type nginxExpected struct {
	FixtureSHA256 string `json:"fixture_sha256"`
	Window        struct {
		Start string `json:"start"`
		End   string `json:"end"`
	} `json:"window"`
	Cases []struct {
		Pack       string `json:"pack"`
		PackSHA256 string `json:"pack_sha256"`
		InWindow   int    `json:"in_window"`
		Outside    int    `json:"outside"`
		Malformed  int    `json:"malformed"`
		Matches    int    `json:"matches"`
		CheckHits  int    `json:"check_hits"`
		IPPresent  int    `json:"ip_present"`
		UAPresent  int    `json:"user_agent_present"`
		Coverage   string `json:"coverage"`
		Incident   string `json:"incident"`
		Findings   []struct {
			Line    int      `json:"line"`
			TimeUTC string   `json:"time_utc"`
			Checks  []string `json:"checks"`
		} `json:"findings"`
	} `json:"cases"`
}

func nginxPack(t *testing.T) advisory.Pack {
	t.Helper()
	pack, err := advisory.Load("../../packs/nginx-training/pack-v0.1.0.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return pack
}

func TestNGINXFixtureUsesExpectedCasesAndSharedReport(t *testing.T) {
	const fixturePath = "../../reference/replay/nginx.jsonl"
	expectedBytes, err := os.ReadFile("../../reference/replay/nginx.expected.json")
	if err != nil {
		t.Fatal(err)
	}
	var expected nginxExpected
	if err = json.Unmarshal(expectedBytes, &expected); err != nil {
		t.Fatal(err)
	}
	fixtureBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(fixtureBytes)
	if hex.EncodeToString(digest[:]) != expected.FixtureSHA256 {
		t.Fatal("NGINX fixture bytes changed without updating expected data")
	}
	start, end, err := ParseWindow(expected.Window.Start, expected.Window.End)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]nginxExpectedCase{}
	for _, c := range expected.Cases {
		cases[c.Pack] = nginxExpectedCase{packSHA: c.PackSHA256, inWindow: c.InWindow, outside: c.Outside, malformed: c.Malformed, matches: c.Matches, hits: c.CheckHits, ipPresent: c.IPPresent, uaPresent: c.UAPresent, coverage: c.Coverage, incident: c.Incident, findings: c.Findings}
	}
	packPaths, err := filepath.Glob("../../packs/nginx-training/pack-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(packPaths) != len(cases) {
		t.Fatalf("expected data names %d NGINX packs, found %d", len(cases), len(packPaths))
	}
	seenPackDigests := map[string]bool{}
	for _, packPath := range packPaths {
		name := filepath.Base(packPath)
		want, ok := cases[name]
		if !ok {
			t.Fatalf("NGINX pack %s has no expected-data case", name)
		}
		pack, err := advisory.Load(packPath)
		if err != nil {
			t.Fatal(err)
		}
		if pack.Definition.Source != "nginx.jsonl" || pack.Definition.Review != "linux.nginx.servicing" {
			t.Fatalf("wrong provider mapping for %s", name)
		}
		if pack.SHA256 != want.packSHA {
			t.Fatalf("pack digest for %s: %s", name, pack.SHA256)
		}
		if seenPackDigests[pack.SHA256] {
			t.Fatal("training definitions must have distinct content digests")
		}
		seenPackDigests[pack.SHA256] = true
		result, err := Process(fixturePath, pack, start, end, 100)
		if err != nil {
			t.Fatal(err)
		}
		if result.Digest != expected.FixtureSHA256 || result.InWindow != want.inWindow || result.Outside != want.outside || result.Malformed != want.malformed || result.TotalMatches != want.matches || result.TotalHits != want.hits || result.IPPresent != want.ipPresent || result.UAPresent != want.uaPresent {
			t.Fatalf("%s counts: %+v", name, result)
		}
		got := BuildReport(result, pack, start, end, time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC))
		if got.Coverage != want.coverage || got.Incident != want.incident || got.SourceKind != "nginx_jsonl_replay" || got.Replay.InputFormat != "nginx.jsonl" {
			t.Fatalf("%s report decision: %+v", name, got)
		}
		metricValues := map[string]int{}
		for _, metric := range got.Metrics {
			if metric.Field == "client_ip" || metric.Field == "user_agent" {
				metricValues[metric.Field] = metric.Numerator
			}
		}
		if metricValues["client_ip"] != want.ipPresent || metricValues["user_agent"] != want.uaPresent {
			t.Fatalf("%s field coverage metrics: %v", name, metricValues)
		}
		if len(got.Findings) != len(want.findings) {
			t.Fatalf("%s findings: %+v", name, got.Findings)
		}
		for i, wf := range want.findings {
			gf := got.Findings[i]
			if gf.Line == nil || *gf.Line != wf.Line || gf.EventTime != wf.TimeUTC || !reflect.DeepEqual(gf.Indicators, wf.Checks) {
				t.Fatalf("%s finding %d = %+v, want %+v", name, i, gf, wf)
			}
		}
		out := t.TempDir()
		if err = report.Write(out, got); err != nil {
			t.Fatal(err)
		}
		reportJSON, err := os.ReadFile(filepath.Join(out, "report.json"))
		if err != nil {
			t.Fatal(err)
		}
		validateReplayJSONSchema(t, reportJSON)
		html, err := os.ReadFile(filepath.Join(out, "report.html"))
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{"TrainingClient/1.0", "192.0.2.44", "/internal/", "PRIVATE_MARKER"} {
			if strings.Contains(string(html), private) || strings.Contains(string(reportJSON), private) {
				t.Fatalf("raw evidence %q leaked into report output", private)
			}
		}
	}
	iisPack := fixturePack(t)
	iisResult, err := Process("../../reference/replay/iis.log", iisPack, start, end, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(iisResult.Records) == 0 || iisResult.Records[0].Line != 5 || iisResult.Records[0].Time.Format(time.RFC3339Nano) != "2026-12-16T01:42:19Z" {
		t.Fatalf("IIS timestamp comparison point changed: %+v", iisResult.Records)
	}
	nginxPackData := nginxPack(t)
	nginxResult, err := Process(fixturePath, nginxPackData, start, end, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(nginxResult.Records) == 0 || nginxResult.Records[0].Time != iisResult.Records[0].Time {
		t.Fatalf("IIS and NGINX normalized times differ: %v / %v", iisResult.Records, nginxResult.Records)
	}
}

type nginxExpectedCase struct {
	packSHA                                     string
	inWindow, outside, malformed, matches, hits int
	ipPresent, uaPresent                        int
	coverage, incident                          string
	findings                                    []struct {
		Line    int      `json:"line"`
		TimeUTC string   `json:"time_utc"`
		Checks  []string `json:"checks"`
	}
}

type offlineSchemaLoader struct{}

func (offlineSchemaLoader) Load(string) (any, error) {
	return nil, fmt.Errorf("external schema loading disabled")
}
func validateReplayJSONSchema(t *testing.T, data []byte) {
	t.Helper()
	schemaBytes, err := os.ReadFile("../../docs/advisory-replay-report-v1alpha1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(schemaBytes)))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(offlineSchemaLoader{})
	compiler.AssertFormat()
	const uri = "urn:caselantern:schema:advisory-replay-report:v1alpha1"
	if err = compiler.AddResource(uri, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(uri)
	if err != nil {
		t.Fatal(err)
	}
	var instance any
	if err = json.Unmarshal(data, &instance); err != nil {
		t.Fatal(err)
	}
	if err = schema.Validate(instance); err != nil {
		t.Fatalf("replay report schema validation: %v", err)
	}
}

func TestNGINXParserRejectsMalformedLinesAndContinues(t *testing.T) {
	pack := nginxPack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T03:00:00Z")
	valid := `{"time_iso8601":"2026-12-15T20:42:19-05:00","remote_addr":"::ffff:192.0.2.44"}`
	lines := []string{
		`{"time_iso8601":"2026-12-16T01:00:00Z","remote_addr":"192.0.2.44","remote_addr":"203.0.113.9"}`,
		`{"time_iso8601":"2026-12-16T01:00:00Z","remote_addr":"192.0.2.44"} {}`,
		`{"time_iso8601":"2026-12-16T01:00:00Z",`,
		`{"time_iso8601":42,"remote_addr":"192.0.2.44"}`,
		`{"time_iso8601":"bad-time","remote_addr":"192.0.2.44"}`,
		`{"time_iso8601":"2026-12-16T01:00:00Z","remote_addr":null,"http_user_agent":true}`,
		valid,
		strings.Repeat("x", MaxLineBytes+1),
		valid,
	}
	path := filepath.Join(t.TempDir(), "invalid.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Process(path, pack, start, end, 10)
	if err != nil {
		t.Fatal(err)
	}
	if result.TotalMatches != 2 || result.TotalHits != 2 || result.Malformed != 4 || result.InvalidTime != 1 || result.InvalidLayout != 2 {
		t.Fatalf("malformed line accounting/recovery: %+v", result)
	}
	if result.Records[0].Line != 7 || result.Records[1].Line != 9 {
		t.Fatalf("physical lines lost: %+v", result.Records)
	}
	if result.Counters["duplicate_json_keys"] != 1 || result.Counters["trailing_json_values"] != 1 || result.Counters["invalid_json"] != 1 || result.Counters["oversized_lines"] != 1 {
		t.Fatalf("skip reasons not exposed: %v", result.Counters)
	}
}

func TestMissingOrNullUserAgentKeepsIPMatch(t *testing.T) {
	pack := nginxPack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T03:00:00Z")
	for _, uaField := range []string{"", `,"http_user_agent":null`} {
		line := `{"time_iso8601":"2026-12-16T01:00:00Z","remote_addr":"192.0.2.44"` + uaField + `}`
		path := filepath.Join(t.TempDir(), "missing-ua.jsonl")
		if err := os.WriteFile(path, []byte(line+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		result, err := Process(path, pack, start, end, 5)
		if err != nil {
			t.Fatal(err)
		}
		if result.TotalMatches != 1 || result.TotalHits != 1 || !reflect.DeepEqual(result.Records[0].Checks, []string{"training-peer"}) || result.UAPresent != 0 {
			t.Fatalf("missing UA erased IP match: %+v", result)
		}
		reportOut := BuildReport(result, pack, start, end, start)
		if reportOut.Coverage != "partial" {
			t.Fatalf("missing UA coverage status: %s", reportOut.Coverage)
		}
	}
}

func TestNGINXUnknownPrivateFieldsNeverReachReports(t *testing.T) {
	pack := nginxPack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T03:00:00Z")
	line := `{"time_iso8601":"2026-12-16T01:00:00Z","remote_addr":"192.0.2.44","http_user_agent":"TrainingClient/1.0","request_uri":"/internal/PRIVATE_MARKER"}`
	path := filepath.Join(t.TempDir(), "private.jsonl")
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Process(path, pack, start, end, 5)
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err = report.Write(out, BuildReport(result, pack, start, end, start)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.json", "report.html"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "PRIVATE_MARKER") || strings.Contains(string(b), "/internal/") {
			t.Fatalf("raw JSONL field leaked into %s", name)
		}
	}
}

func TestNGINXWrongOptionalTypesKeepValidMatchButShowGap(t *testing.T) {
	pack := nginxPack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T03:00:00Z")
	line := `{"time_iso8601":"2026-12-16T01:00:00Z","remote_addr":"192.0.2.44","http_user_agent":false}`
	path := filepath.Join(t.TempDir(), "wrong-type.jsonl")
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Process(path, pack, start, end, 5)
	if err != nil {
		t.Fatal(err)
	}
	if result.TotalHits != 1 || result.InvalidLayout != 1 || result.Counters["invalid_user_agent_type"] != 1 {
		t.Fatalf("wrong optional type handling: %+v", result)
	}
}

func FuzzNGINXRecord(f *testing.F) {
	for _, seed := range []string{`{"time_iso8601":"2026-12-16T00:00:00Z","remote_addr":"192.0.2.44"}`, `{"x":1,"x":2}`, `{} {}`, `null`, `{"nested":{"a":1,"a":2}}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) { _, _ = decodeNGINXRecord(line) })
}

func BenchmarkReplayNGINXSyntheticSizes(b *testing.B) {
	pack, err := advisory.Load("../../packs/nginx-training/pack-v0.1.0.yaml")
	if err != nil {
		b.Fatal(err)
	}
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T02:00:00Z")
	row := []byte("{\"time_iso8601\":\"2026-12-16T01:00:00Z\",\"remote_addr\":\"198.51.100.9\",\"http_user_agent\":\"SyntheticBrowser/1.0\"}\n")
	for _, rows := range []int{100_000, 500_000} {
		b.Run(fmt.Sprintf("rows_%d", rows), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "synthetic.jsonl")
			f, err := os.Create(path)
			if err != nil {
				b.Fatal(err)
			}
			for i := 0; i < rows; i++ {
				if _, err = f.Write(row); err != nil {
					b.Fatal(err)
				}
			}
			if err = f.Close(); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(rows * len(row)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err = Process(path, pack, start, end, 1); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
