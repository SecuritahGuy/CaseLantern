package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func TestTomcatResearchFixture(t *testing.T) {
	const fixture = "../../reference/tomcat/response-integrity.json"
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	assertTomcatSchema(t, "../../docs/tomcat-response-integrity-v1alpha1.schema.json", raw)
	r, err := Import(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if r.InputSHA256 != sha256Hex(raw) || r.Coverage != "partial" || r.Incident != "review_required" ||
		r.Applicability != "unknown" || r.Verification != "unknown" || r.UniqueRecords != 2 || len(r.Findings) != 2 {
		t.Fatalf("unexpected summary: %+v", r)
	}
	wantCounts := map[string]int{
		"issued_rows": 10, "received_rows": 9, "assessable_pairs": 5, "equal_pairs": 3,
		"mismatched_pairs": 2, "unassessable_issued_rows": 5, "orphan_received_rows": 1, "invalid_received_keys": 0,
		"issued_invalid_keys": 0, "issued_ambiguous_rows": 1, "issued_missing_counterpart": 3,
		"issued_missing_expected_marker": 0, "issued_missing_observed_marker": 1,
		"received_ambiguous_rows": 2, "received_missing_observed_marker": 1, "received_missing_expected_marker": 0,
		"mismatches_with_lifecycle_context": 0, "mismatches_with_contrary_context": 2, "mismatches_with_unknown_context": 0,
	}
	if !reflect.DeepEqual(r.Sources[0].Counts, wantCounts) {
		t.Fatalf("unexpected pairing counts: %v", r.Sources[0].Counts)
	}
	for i, pair := range [][2]string{{"/issued/1", "/received/0"}, {"/issued/7", "/received/5"}} {
		f := r.Findings[i]
		if len(f.References) != 2 || f.References[0].Pointer != pair[0] ||
			f.References[1].Pointer != pair[1] || f.Kind != "behavioral_lead" || f.IdentityStrength != "weak" {
			t.Fatalf("finding lost its paired references: %+v", f)
		}
	}
	refs := r.Sources[1].References
	if len(refs) != 1 || refs[0].Pointer != "/issued/2" {
		t.Fatalf("unexpected lifecycle references: %+v", refs)
	}
	out := t.TempDir()
	if err := Write(out, r); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report.json", "report.html"} {
		report, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "report.json" {
			assertTomcatSchema(t, "../../docs/advisory-report-v1alpha1.schema.json", report)
		}
		for _, private := range []string{"blue1", "red1", "blue4", "red4", `"lab"`, `"other"`} {
			if bytes.Contains(report, []byte(private)) {
				t.Fatalf("%s exposed evidence text %q", name, private)
			}
		}
		for _, pointer := range []string{"/issued/1", "/received/0", "/issued/2"} {
			if !bytes.Contains(report, []byte(pointer)) {
				t.Fatalf("%s missing pointer %q", name, pointer)
			}
		}
	}
}

func TestTomcatContextAndAmbiguityDoNotTriggerReview(t *testing.T) {
	input := []byte(`{"schema":"tomcat-response-integrity/v1alpha1","issued":[
		{"run":"r","attempt":"dup","expected":"one","backend":"h2","async_at_close":true},
		{"run":"r","attempt":"dup","expected":"one"},
		{"run":"r","attempt":"other-side","expected":"two"},
		{"run":"r","attempt":"blank","expected":"   "},
		{"run":"r","attempt":"no-key","expected":"four"}
	],"received":[
		{"run":"r","attempt":"dup","observed":"different"},
		{"run":"r","attempt":"other-side","observed":"different"},
		{"run":"r","attempt":"other-side","observed":"different"},
		{"run":"r","attempt":"blank","observed":"different"},
		{"run":"r","attempt":null,"observed":"different"}
	]}`)
	r, err := importTomcatIntegrity(input, input)
	if err != nil {
		t.Fatal(err)
	}
	if r.Incident != "undetermined" || r.UniqueRecords != 0 || r.Coverage != "unavailable" ||
		r.Sources[0].Counts["unassessable_issued_rows"] != 5 ||
		r.Sources[0].Counts["invalid_received_keys"] != 1 || r.Sources[1].Counts["context_rows"] != 1 {
		t.Fatalf("ambiguous evidence produced a conclusion: %+v", r)
	}
}

func TestTomcatStrictInput(t *testing.T) {
	const start = `{"schema":"tomcat-response-integrity/v1alpha1",`
	for _, tail := range []string{
		`"issued":[]}`,
		`"issued":null,"received":[]}`,
		`"issued":[null],"received":[]}`,
		`"issued":[{"run":"r","run":"other"}],"received":[]}`,
		`"issued":[{"Run":"r"}],"received":[]}`,
		`"issued":[{"status":99}],"received":[]}`,
		`"issued":[{"async_at_close":"true"}],"received":[]}`,
		`"issued":[{"backend":"h3"}],"received":[]}`,
		`"issued":[],"received":[{"observed":"` + strings.Repeat("x", 513) + `"}]}`,
	} {
		input := []byte(start + tail)
		if _, err := importTomcatIntegrity(input, input); err == nil {
			t.Fatalf("accepted invalid evidence: %.200s", input)
		}
	}
}

func assertTomcatSchema(t *testing.T, path string, data []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(rejectRemoteReportSchema{})
	const uri = "urn:caselantern:tomcat-contract-test"
	if err := compiler.AddResource(uri, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(uri)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(instance); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func TestTomcatSupplementalCases(t *testing.T) {
	const dir = "testdata/tomcat-review"
	type expectation struct {
		File             string
		SHA256           string
		ExpectedImport   string `json:"expected_import"`
		SchemaValid      *bool  `json:"schema_valid"`
		Assessable       int    `json:"assessable_pairs"`
		Equal            int    `json:"equal_pairs"`
		Mismatches       int    `json:"mismatched_pairs"`
		Unassessable     int    `json:"unassessable_issued_rows"`
		Orphan           int    `json:"orphan_received_rows"`
		InvalidReceived  int    `json:"invalid_received_keys"`
		Incident         string
		Coverage         string
		MismatchPointers [][]string `json:"mismatch_pointers"`
		ContextPointers  []string   `json:"context_pointers"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []expectation
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) != 14 {
		t.Fatal("invalid supplemental expectations")
	}
	schemaBytes, err := os.ReadFile("../../docs/tomcat-response-integrity-v1alpha1.schema.json")
	if err != nil {
		t.Fatal("input schema unavailable")
	}
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaBytes))
	if err != nil {
		t.Fatal("input schema invalid")
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(rejectRemoteReportSchema{})
	const uri = "urn:caselantern:tomcat-supplemental"
	if err = compiler.AddResource(uri, schemaDoc); err != nil {
		t.Fatal("input schema resource invalid")
	}
	schema, err := compiler.Compile(uri)
	if err != nil {
		t.Fatal("input schema compilation failed")
	}
	files, err := filepath.Glob(filepath.Join(dir, "cases", "*.json"))
	if err != nil || len(files) != 14 {
		t.Fatal("expected 14 fixture files")
	}
	seen := make(map[string]bool, 14)
	for _, tc := range cases {
		path := filepath.Join(dir, tc.File)
		if tc.SchemaValid == nil || (tc.ExpectedImport != "accept" && tc.ExpectedImport != "reject") ||
			filepath.Dir(tc.File) != "cases" || seen[path] {
			t.Fatal("invalid or duplicate supplemental expectation")
		}
		seen[path] = true
	}
	for _, file := range files {
		if !seen[file] {
			t.Fatal("fixture missing from supplemental expectations")
		}
	}
	for _, tc := range cases {
		t.Run(filepath.Base(tc.File), func(t *testing.T) {
			path := filepath.Join(dir, tc.File)
			data, err := os.ReadFile(path)
			if err != nil || sha256Hex(data) != tc.SHA256 {
				t.Fatal("supplemental fixture differs from its pinned digest")
			}
			instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
			if err != nil {
				t.Fatal("fixture contains malformed JSON")
			}
			schemaErr := schema.Validate(instance)
			if (schemaErr == nil) != *tc.SchemaValid {
				t.Fatal("input schema validity differs from expectation")
			}
			r, err := Import(path)
			if tc.ExpectedImport == "reject" {
				if !errors.Is(err, errTomcatIntegrity) {
					t.Fatal("invalid input did not fail Tomcat evidence validation")
				}
				return
			}
			if err != nil {
				t.Fatal("valid input rejected")
			}
			c := r.Sources[0].Counts
			if c["assessable_pairs"] != tc.Assessable || c["equal_pairs"] != tc.Equal ||
				c["mismatched_pairs"] != tc.Mismatches || c["unassessable_issued_rows"] != tc.Unassessable ||
				c["orphan_received_rows"] != tc.Orphan || c["invalid_received_keys"] != tc.InvalidReceived ||
				r.Incident != tc.Incident || r.Coverage != tc.Coverage {
				t.Fatalf("unexpected aggregate counts or status: %v %s/%s", c, r.Coverage, r.Incident)
			}
			receivedTotal := c["assessable_pairs"] + c["orphan_received_rows"] + c["invalid_received_keys"] +
				c["received_ambiguous_rows"] + c["received_missing_observed_marker"] + c["received_missing_expected_marker"]
			issuedTotal := c["assessable_pairs"] + c["issued_invalid_keys"] + c["issued_ambiguous_rows"] +
				c["issued_missing_counterpart"] + c["issued_missing_expected_marker"] + c["issued_missing_observed_marker"]
			if c["received_rows"] != receivedTotal || c["issued_rows"] != issuedTotal {
				t.Fatal("pairing reasons do not account for each row exactly once")
			}
			var overlaps int
			mismatchPointers := make([][]string, 0, len(r.Findings))
			for _, finding := range r.Findings {
				if len(finding.References) != 2 || finding.IdentityStrength != "weak" {
					t.Fatal("missing pair or changed identity strength")
				}
				p := finding.References[0].Pointer
				if slices.Contains(tc.ContextPointers, p) {
					overlaps++
				}
				mismatchPointers = append(mismatchPointers, []string{p, finding.References[1].Pointer})
			}
			contextPointers := make([]string, 0, len(r.Sources[1].References))
			for _, ref := range r.Sources[1].References {
				contextPointers = append(contextPointers, ref.Pointer)
			}
			if !reflect.DeepEqual(mismatchPointers, tc.MismatchPointers) || !slices.Equal(contextPointers, tc.ContextPointers) {
				t.Fatal("fixture evidence pointers differ")
			}
			if c["mismatches_with_lifecycle_context"] != overlaps ||
				c["mismatches_with_lifecycle_context"]+c["mismatches_with_contrary_context"]+c["mismatches_with_unknown_context"] != tc.Mismatches {
				t.Fatal("same-record context counts differ")
			}
		})
	}
}

func TestTomcatUTF8ByteAndRowLimits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		row   string
		limit int
	}{
		{"run", `"run":%q`, 128}, {"attempt", `"attempt":%q`, 128},
		{"expected", `"expected":%q`, 512}, {"observed", `"observed":%q`, 512},
		{"edge", `"edge":%q`, 32},
	} {
		for _, delta := range []int{0, 2} {
			t.Run(fmt.Sprintf("%s-%d", tc.name, delta), func(t *testing.T) {
				value := strings.Repeat("é", (tc.limit+delta)/2)
				row := fmt.Sprintf("{"+tc.row+"}", value)
				issued, received := "[]", "[]"
				if tc.name == "observed" {
					received = "[" + row + "]"
				} else {
					issued = "[" + row + "]"
				}
				raw := []byte(`{"schema":"tomcat-response-integrity/v1alpha1","issued":` + issued + `,"received":` + received + `}`)
				_, err := importTomcatIntegrity(raw, raw)
				if (err == nil) != (delta == 0) {
					t.Fatalf("unexpected boundary outcome for %s", tc.name)
				}
			})
		}
	}
	for _, side := range []string{"issued", "received"} {
		for _, count := range []int{10000, 10001} {
			t.Run(fmt.Sprintf("%s-%d", side, count), func(t *testing.T) {
				rows := "[" + strings.TrimSuffix(strings.Repeat("{},", count), ",") + "]"
				issued, received := "[]", "[]"
				if side == "issued" {
					issued = rows
				} else {
					received = rows
				}
				raw := []byte(`{"schema":"tomcat-response-integrity/v1alpha1","issued":` + issued + `,"received":` + received + `}`)
				_, err := importTomcatIntegrity(raw, raw)
				if (err == nil) != (count == 10000) {
					t.Fatalf("unexpected row limit outcome for %s", side)
				}
			})
		}
	}
}

func TestTomcatPrivateValuesDoNotAppearInReports(t *testing.T) {
	raw := []byte(`{"schema":"tomcat-response-integrity/v1alpha1","issued":[{"run":"PRIVATE_RUN_5a","attempt":"PRIVATE_ATTEMPT_5b","expected":"PRIVATE_EXPECTED_5c","backend":"h2","async_at_close":true,"edge":"PRIVATE_EDGE_5d"}],"received":[{"run":"PRIVATE_RUN_5a","attempt":"PRIVATE_ATTEMPT_5b","observed":"PRIVATE_OBSERVED_5e"}]}`)
	r, err := importTomcatIntegrity(raw, raw)
	if err != nil {
		t.Fatal("valid synthetic evidence rejected")
	}
	out := t.TempDir()
	if err = Write(out, r); err != nil {
		t.Fatal("report write failed")
	}
	for _, name := range []string{"report.json", "report.html"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal("report read failed")
		}
		if bytes.Contains(b, []byte("PRIVATE_")) {
			t.Fatalf("%s exposed a private value", name)
		}
		if name == "report.html" {
			text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(string(b), " ")
			if strings.Contains(html.UnescapeString(text), "PRIVATE_") {
				t.Fatal("rendered HTML exposed a private value")
			}
			for _, want := range []string{"CVE-2026-136989", sha256Hex(raw), "Compared 1 of 1 issued responses", "1 had both reported backend HTTP/2"} {
				if !strings.Contains(text, want) {
					t.Fatal("HTML lacks required evidence summary")
				}
			}
		}
	}
}
