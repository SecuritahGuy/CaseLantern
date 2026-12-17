package report

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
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
