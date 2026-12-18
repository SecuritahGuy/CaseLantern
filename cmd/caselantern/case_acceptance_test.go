package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/SecuritahGuy/caselantern/internal/casework"
	reportpkg "github.com/SecuritahGuy/caselantern/internal/report"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

type caseManifest struct {
	AnalysisTime string `json:"analysis_time"`
	Cases        []struct {
		Name, Scope, Advisory string
		Arguments             [][]*string
		MaxRecords            int    `json:"max_records"`
		ExpectedExit          int    `json:"expected_exit"`
		ExpectedDiagnostic    string `json:"expected_diagnostic"`
		ExpectedRows          []struct {
			MappingID              string  `json:"mapping_id"`
			State                  string  `json:"state"`
			AssetAlias             *string `json:"asset_alias"`
			InputSHA256            string  `json:"input_sha256"`
			PackSHA256             string  `json:"pack_sha256"`
			Coverage, Incident     string
			Matches, Hits, Omitted int
			RetainedLines          []int `json:"retained_lines"`
			SharedInput            bool  `json:"shared_input"`
		} `json:"expected_rows"`
	} `json:"cases"`
}

func TestCaseReplayAcceptance(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	kit := filepath.Join(root, "internal/casework/testdata")
	raw, err := os.ReadFile(filepath.Join(kit, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest caseManifest
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cases) != 29 {
		t.Fatalf("cases: %d", len(manifest.Cases))
	}
	tmp := t.TempDir()
	binary := filepath.Join(tmp, "caselantern")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, ".")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build: %v %s", e, b)
	}
	resolve := func(s string) string {
		if s == "ABSENT" {
			return filepath.Join(tmp, "absent")
		}
		if strings.HasPrefix(s, "kit/") {
			return filepath.Join(kit, filepath.FromSlash(strings.TrimPrefix(s, "kit/")))
		}
		return filepath.Join(root, filepath.FromSlash(s))
	}
	schemaBytes, err := os.ReadFile(filepath.Join(root, "docs/case-summary-v1alpha1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaBytes))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err = compiler.AddResource("urn:case-summary", schemaDoc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("urn:case-summary")
	if err != nil {
		t.Fatal(err)
	}
	counts := map[int]int{}
	var both []byte
	childBoth := map[string][]byte{}
	for _, tc := range manifest.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			out := filepath.Join(tmp, tc.Name)
			args := []string{"case", "replay", "--scope", resolve(tc.Scope), "--advisory", resolve(tc.Advisory), "--out", out, "--analysis-time", manifest.AnalysisTime, "--max-records", strconv.Itoa(tc.MaxRecords)}
			byID := map[string][]*string{}
			for _, a := range tc.Arguments {
				if len(a) != 3 || a[0] == nil {
					t.Fatal("invalid test argument")
				}
				byID[*a[0]] = a
				if a[1] != nil {
					args = append(args, "--pack", *a[0]+"="+resolve(*a[1]))
				}
				if a[2] != nil {
					args = append(args, "--input", *a[0]+"="+resolve(*a[2]))
				}
			}
			cmd := exec.Command(binary, args...)
			output, e := cmd.CombinedOutput()
			code := 0
			if e != nil {
				if x, ok := e.(*exec.ExitError); ok {
					code = x.ExitCode()
				} else {
					t.Fatal(e)
				}
			}
			counts[code]++
			if code != tc.ExpectedExit {
				t.Fatalf("exit %d expected %d: %s", code, tc.ExpectedExit, output)
			}
			if code != 0 {
				if tc.ExpectedDiagnostic == "" || string(output) != tc.ExpectedDiagnostic+"\n" {
					t.Fatalf("rejection stage = %q, want %q", output, tc.ExpectedDiagnostic)
				}
				if _, e := os.Lstat(out); !os.IsNotExist(e) {
					t.Fatal("failed case left output")
				}
				if bytes.Contains(output, []byte(tmp)) || bytes.Contains(output, []byte(root)) {
					t.Fatal("diagnostic exposed path")
				}
				return
			}
			b, e := os.ReadFile(filepath.Join(out, "case.json"))
			if e != nil {
				t.Fatal(e)
			}
			var document any
			if err = json.Unmarshal(b, &document); err != nil {
				t.Fatal(err)
			}
			if err = schema.Validate(document); err != nil {
				t.Fatalf("case summary schema: %v", err)
			}
			var summary caseSummary
			if e = json.Unmarshal(b, &summary); e != nil {
				t.Fatal(e)
			}
			if summary.Schema != "case-summary/v1alpha1" || len(summary.Rows) != len(tc.ExpectedRows) {
				t.Fatal("summary shape")
			}
			assertCaseInvariants(t, summary)
			html, readErr := os.ReadFile(filepath.Join(out, "case.html"))
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, row := range summary.Rows {
				if !bytes.Contains(html, []byte(row.State)) {
					t.Fatalf("HTML missing state %s", row.State)
				}
				if row.State == "evaluated" {
					if !bytes.Contains(html, []byte(row.PackID)) || !bytes.Contains(html, []byte(row.PackVersion)) {
						t.Fatal("HTML missing pack")
					}
					sharedLabel := bytes.Contains(html, []byte("Shared input SHA-256: "+row.InputSHA256))
					if sharedLabel != *row.SharedInput {
						t.Fatalf("HTML shared input label incorrect for %s", row.MappingID)
					}
				}
			}
			if tc.Name == "empty-input" && !bytes.Contains(html, []byte("evidence unavailable")) {
				t.Fatal("unavailable evidence not explained")
			}
			if tc.Name == "no-match" && !bytes.Contains(html, []byte("0 matching records")) {
				t.Fatal("zero matches not shown")
			}

			if tc.Name == "both" {
				both = append([]byte(nil), b...)
			}
			if tc.Name == "order" && !bytes.Equal(b, both) {
				t.Fatal("order changed summary")
			}
			for i, w := range tc.ExpectedRows {
				r := summary.Rows[i]
				if r.MappingID != w.MappingID || r.State != w.State || !reflect.DeepEqual(r.AssetAlias, w.AssetAlias) {
					t.Fatalf("row %d identity: %+v", i, r)
				}
				if r.State != "evaluated" {
					if r.Hits != nil || r.Matches != nil || r.JSON != "" || r.HTML != "" {
						t.Fatal("unevaluated row has result")
					}
					continue
				}
				if r.InputSHA256 != w.InputSHA256 || r.PackSHA256 != w.PackSHA256 || r.Coverage != w.Coverage || r.Incident != w.Incident || r.Matches == nil || *r.Matches != w.Matches || r.Hits == nil || *r.Hits != w.Hits || r.Omitted == nil || *r.Omitted != w.Omitted || r.SharedInput == nil || *r.SharedInput != w.SharedInput {
					t.Fatalf("row %d result: %+v", i, r)
				}
				child, e := os.ReadFile(filepath.Join(out, filepath.FromSlash(r.JSON)))
				if e != nil {
					t.Fatal(e)
				}
				if casework.Digest(child) != r.ReportSHA256 {
					t.Fatal("child digest")
				}
				var report reportpkg.Report
				if e = json.Unmarshal(child, &report); e != nil {
					t.Fatal(e)
				}
				lines := []int{}
				for _, f := range report.Findings {
					if f.Line != nil {
						lines = append(lines, *f.Line)
					}
				}
				if !reflect.DeepEqual(lines, w.RetainedLines) {
					t.Fatalf("lines %v expected %v", lines, w.RetainedLines)
				}
				a := byID[r.MappingID]
				inputBytes, readErr := os.ReadFile(resolve(*a[2]))
				if readErr != nil || casework.Digest(inputBytes) != r.InputSHA256 {
					t.Fatal("independent input digest mismatch")
				}
				direct := filepath.Join(tmp, fmt.Sprintf("direct-%s-%d", tc.Name, i))
				replay := exec.Command(binary, "replay", "--pack", resolve(*a[1]), "--input", resolve(*a[2]), "--advisory", resolve(tc.Advisory), "--start", summary.Start, "--end", summary.End, "--analysis-time", manifest.AnalysisTime, "--max-records", strconv.Itoa(tc.MaxRecords), "--out", direct)
				if o, e := replay.CombinedOutput(); e != nil {
					t.Fatalf("direct replay: %v %s", e, o)
				}
				for _, n := range []string{"report.json", "report.html"} {
					got, e := os.ReadFile(filepath.Join(out, filepath.FromSlash(strings.TrimSuffix(r.JSON, "report.json")+n)))
					if e != nil {
						t.Fatal(e)
					}
					want, e := os.ReadFile(filepath.Join(direct, n))
					if e != nil || !bytes.Equal(got, want) {
						t.Fatalf("direct %s differs: %v", n, e)
					}
					key := r.MappingID + n
					if tc.Name == "both" {
						childBoth[key] = got
					}
					if (tc.Name == "order" || tc.Name == "same-instants") && !bytes.Equal(got, childBoth[key]) {
						t.Fatalf("%s differs from both", n)
					}
				}
			}
		})
	}
	if !reflect.DeepEqual(counts, map[int]int{0: 13, 2: 14, 3: 2}) {
		t.Fatalf("split %v", counts)
	}
	t.Logf("acceptance exits: %v", counts)
}

func assertCaseInvariants(t *testing.T, s caseSummary) {
	t.Helper()
	requested, evaluated := 0, 0
	ids := map[string]bool{}
	hashes := map[string]int{}
	for i, r := range s.Rows {
		if ids[r.MappingID] {
			t.Fatalf("duplicate mapping %s", r.MappingID)
		}
		ids[r.MappingID] = true
		if r.State != "out_of_scope" {
			requested++
		}
		if r.State != "evaluated" {
			continue
		}
		evaluated++
		hashes[r.InputSHA256]++
		if r.JSON != fmt.Sprintf("source-%03d/report.json", i+1) || r.HTML != fmt.Sprintf("source-%03d/report.html", i+1) {
			t.Fatalf("report paths at row %d", i)
		}
		if r.Matches == nil || r.Retained == nil || r.Omitted == nil || *r.Matches != *r.Retained+*r.Omitted {
			t.Fatalf("retention arithmetic at row %d", i)
		}
	}
	if requested != s.Requested || evaluated != s.Evaluated {
		t.Fatalf("summary counts requested=%d evaluated=%d", requested, evaluated)
	}
	for _, r := range s.Rows {
		if r.State == "evaluated" && (r.SharedInput == nil || *r.SharedInput != (hashes[r.InputSHA256] > 1)) {
			t.Fatal("shared evidence indicator mismatch")
		}
	}
}
