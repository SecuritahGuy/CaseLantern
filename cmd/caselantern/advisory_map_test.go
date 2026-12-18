package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func TestAdvisoryMapAcceptance(t *testing.T) {
	const dir = "../../internal/advisory/testdata/advisory-map"
	raw, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Tests []struct {
			Map     string            `json:"map"`
			Pack    string            `json:"pack"`
			SHA     string            `json:"advisory_sha256"`
			Exit    int               `json:"expected_exit"`
			Catalog map[string]string `json:"catalog"`
		} `json:"tests"`
	}
	if json.Unmarshal(raw, &fixture) != nil || len(fixture.Tests) != 19 {
		t.Fatal("invalid acceptance manifest")
	}
	reports := map[string]map[string]any{}
	for i, tc := range fixture.Tests {
		t.Run(fmt.Sprintf("%02d", i+1), func(t *testing.T) {
			path := filepath.Join(dir, tc.Map)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if changeHash(data) != tc.SHA {
				t.Fatal("map fixture digest mismatch")
			}
			pack := filepath.Join("../..", tc.Pack)
			if got := run([]string{"validate", "--advisory", path, "--pack", pack}); got != tc.Exit {
				t.Fatalf("validate exit %d want %d", got, tc.Exit)
			}
			input := "../../reference/replay/iis.log"
			if strings.Contains(tc.Pack, "nginx") {
				input = "../../reference/replay/nginx.jsonl"
			}
			if tc.Exit != 0 {
				input = filepath.Join(t.TempDir(), "absent")
			}
			out := filepath.Join(t.TempDir(), "report")
			args := []string{"replay", "--advisory", path, "--pack", pack, "--input", input, "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-16T04:00:00Z", "--analysis-time", "2026-12-17T00:00:00Z", "--out", out}
			if got := run(args); got != tc.Exit {
				t.Fatalf("replay exit %d want %d", got, tc.Exit)
			}
			if tc.Exit != 0 {
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatal("rejected replay left output")
				}
				return
			}
			report := readReport(t, out)
			reportBytes, err := os.ReadFile(filepath.Join(out, "report.json"))
			if err != nil {
				t.Fatal(err)
			}
			assertReplaySchema(t, reportBytes)
			catalog := report["catalog"].(map[string]any)
			if len(catalog) != 4 {
				t.Fatal("catalog fields differ")
			}
			for k, v := range tc.Catalog {
				if catalog[k] != v {
					t.Fatal("catalog binding differs")
				}
			}
			html, err := os.ReadFile(filepath.Join(out, "report.html"))
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range tc.Catalog {
				if !bytes.Contains(html, []byte(v)) {
					t.Fatal("HTML missing binding")
				}
			}
			for _, private := range []string{"TrainingClient/1.0", "192.0.2.44", "/support", path} {
				if bytes.Contains(html, []byte(private)) {
					t.Fatal("HTML exposed private evidence")
				}
			}
			if report["applicability"] != "unknown" || report["change"] != "unknown" || report["verification"] != "unknown" {
				t.Fatal("binding inferred posture")
			}
			reports[tc.Map+"|"+tc.Pack] = report
		})
	}
	a := reports["maps/web-1.0.0.yaml|packs/iis-training/pack.yaml"]
	b := reports["maps/web-1.1.0.yaml|packs/iis-training/pack.yaml"]
	delete(a["catalog"].(map[string]any), "advisory_revision")
	delete(a["catalog"].(map[string]any), "advisory_sha256")
	delete(b["catalog"].(map[string]any), "advisory_revision")
	delete(b["catalog"].(map[string]any), "advisory_sha256")
	if !reflect.DeepEqual(a, b) {
		t.Fatal("IIS reports differ beyond advisory revision and digest")
	}
	iis := reports["maps/web-1.0.0.yaml|packs/iis-training/pack.yaml"]
	nginx1 := reports["maps/web-1.0.0.yaml|packs/nginx-training/pack-v0.1.0.yaml"]
	nginx2 := reports["maps/web-1.1.0.yaml|packs/nginx-training/pack-v0.2.0.yaml"]
	for _, tc := range []struct {
		r             map[string]any
		lines         []int
		records, hits int
	}{
		{iis, []int{5, 9}, 2, 3}, {nginx1, []int{1}, 1, 2}, {nginx2, []int{1, 2}, 2, 2},
	} {
		findings := tc.r["findings"].([]any)
		replay := tc.r["replay"].(map[string]any)
		if len(findings) != tc.records || int(replay["total_check_hits"].(float64)) != tc.hits {
			t.Fatal("replay totals differ")
		}
		for i, finding := range findings {
			if int(finding.(map[string]any)["line"].(float64)) != tc.lines[i] {
				t.Fatal("independent line pointers differ")
			}
		}
	}
	if nginx1["input_sha256"] != nginx2["input_sha256"] {
		t.Fatal("NGINX input identity changed")
	}
	// Check IDs are local to each mapping even where the two packs use the same names.
	if iis["findings"].([]any)[0].(map[string]any)["indicators"].([]any)[0] !=
		nginx1["findings"].([]any)[0].(map[string]any)["indicators"].([]any)[0] {
		t.Fatal("independent mappings did not preserve their local check IDs")
	}
}

func changeHash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func TestAdvisoryFlagAndBindingEdgeCases(t *testing.T) {
	pack := "../../packs/iis-training/pack.yaml"
	path := "../../internal/advisory/testdata/advisory-map/maps/web-1.0.0.yaml"
	for _, args := range [][]string{
		{"validate", "--pack", pack, "--advisory="},
		{"validate", "--pack", pack, "--advisory", path, "--advisory", path},
		{"replay", "--pack", pack, "--advisory=", "--input", "absent", "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-17T00:00:00Z", "--out", "absent"},
	} {
		if run(args) != 2 {
			t.Fatal("invalid advisory flag accepted")
		}
	}
	if run([]string{"validate", "--pack", pack, "--advisory", filepath.Join(t.TempDir(), "missing")}) != 3 {
		t.Fatal("missing advisory file not reported as I/O")
	}
	out := filepath.Join(t.TempDir(), "unbound")
	if run([]string{"replay", "--pack", pack, "--input", "../../reference/replay/iis.log", "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-17T00:00:00Z", "--out", out}) != 0 {
		t.Fatal("legacy replay failed")
	}
	if len(readReport(t, out)["catalog"].(map[string]any)) != 0 {
		t.Fatal("unbound report contains binding")
	}
	for _, cap := range []int{0, 1, 10000} {
		out := filepath.Join(t.TempDir(), "report")
		if run([]string{"replay", "--advisory", path, "--pack", pack, "--input", "../../reference/replay/iis.log", "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-16T04:00:00Z", "--out", out, "--max-records", fmt.Sprint(cap)}) != 0 {
			t.Fatal("bound replay failed")
		}
		r := readTomcatWorkflow(t, out)
		if r.UniqueRecords != 2 || len(r.Findings) != min(cap, 2) || r.Replay.TotalCheckHits != 3 || r.Replay.OmittedMatchRecords != 2-min(cap, 2) {
			t.Fatal("retention changed counts")
		}
	}
	if _, err := advisory.LoadMap(path); err != nil {
		t.Fatal("local map unavailable")
	}
}

type noRemoteMapSchema struct{}

func (noRemoteMapSchema) Load(string) (any, error) {
	return nil, fmt.Errorf("remote schema unavailable")
}
func assertReplaySchema(t *testing.T, raw []byte) {
	t.Helper()
	b, err := os.ReadFile("../../docs/advisory-replay-report-v1alpha1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(noRemoteMapSchema{})
	c.AssertFormat()
	const uri = "urn:caselantern:map-replay-test"
	if err = c.AddResource(uri, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile(uri)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err = schema.Validate(instance); err != nil {
		t.Fatalf("bound replay schema invalid: %v", err)
	}
}
