package advisory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validPack = `api: advisory/v1alpha1
id: sample-pack
version: "1.2.3"
owner: response-team
purpose: triage
source: iis.w3c
checks:
  - id: peer
    field: client.ip
    equals: "::ffff:192.0.2.44"
review: windows.iis.servicing
`

func TestParseNormalizesIPAndHashesOriginal(t *testing.T) {
	p, err := Parse([]byte(validPack))
	if err != nil {
		t.Fatal(err)
	}
	if p.Definition.Checks[0].IP.String() != "192.0.2.44" || p.Definition.Checks[0].Value != "192.0.2.44" {
		t.Fatalf("IP not normalized: %+v", p.Definition.Checks[0])
	}
	if len(p.SHA256) != 64 {
		t.Fatalf("digest: %q", p.SHA256)
	}
}
func TestParseRejectsUnsafeOrInvalidDefinitions(t *testing.T) {
	cases := map[string]string{
		"duplicate key":              strings.Replace(validPack, "id: sample-pack", "id: first\nid: sample-pack", 1),
		"duplicate check":            strings.Replace(validPack, "  - id: peer\n    field: client.ip\n    equals: \"::ffff:192.0.2.44\"", "  - id: peer\n    field: client.ip\n    equals: \"192.0.2.44\"\n  - id: peer\n    field: user_agent\n    equals: agent", 1),
		"unknown field":              strings.Replace(validPack, "purpose: triage", "purpose: triage\nextra: nope", 1),
		"wrong scalar type":          strings.Replace(validPack, "version: \"1.2.3\"", "version: 123", 1),
		"unsupported source":         strings.Replace(validPack, "source: iis.w3c", "source: arbitrary", 1),
		"mismatched provider review": strings.Replace(validPack, "source: iis.w3c", "source: nginx.jsonl", 1),
		"unknown capability":         strings.Replace(validPack, "field: client.ip", "field: arbitrary", 1),
		"alias":                      strings.Replace(validPack, "equals: \"::ffff:192.0.2.44\"", "equals: *shared", 1),
		"anchored alias":             strings.Replace(strings.Replace(validPack, "id: sample-pack", "id: &pack sample-pack", 1), "owner: response-team", "owner: *pack", 1),
		"anchor":                     strings.Replace(validPack, "equals: \"::ffff:192.0.2.44\"", "equals: &shared 192.0.2.44", 1),
		"merge":                      strings.Replace(validPack, "purpose: triage", "purpose: triage\n<<: {x: y}", 1),
		"tag":                        strings.Replace(validPack, "version: \"1.2.3\"", "version: !!str 1.2.3", 1),
		"multiple documents":         validPack + "---\napi: bad\n",
		"invalid IP":                 strings.Replace(validPack, "::ffff:192.0.2.44", "not-an-ip", 1),
		"invalid api":                strings.Replace(validPack, "advisory/v1alpha1", "advisory/v9", 1),
		"oversized scalar":           strings.Replace(validPack, "purpose: triage", "purpose: "+strings.Repeat("x", maxScalar+1), 1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(input)); err == nil {
				t.Fatal("accepted invalid pack")
			}
		})
	}
}

func TestParseEnforcesResourceLimits(t *testing.T) {
	if _, err := Parse(make([]byte, MaxPackBytes+1)); err == nil {
		t.Fatal("accepted oversized pack")
	}
	deep := validPack + "deep: " + strings.Repeat("[", maxDepth+2) + "x" + strings.Repeat("]", maxDepth+2) + "\n"
	if _, err := Parse([]byte(deep)); err == nil {
		t.Fatal("accepted excessive YAML depth")
	}
	var many strings.Builder
	// This exceeds the YAML node budget before semantic checks.
	many.WriteString("api: advisory/v1alpha1\nid: nodes\nversion: \"1.0.0\"\nowner: ops\npurpose: test\nsource: iis.w3c\nchecks:\n")
	for i := 0; i < 1400; i++ {
		fmt.Fprintf(&many, "  - id: check-%d\n    field: user_agent\n    equals: agent\n", i)
	}
	many.WriteString("review: windows.iis.servicing\n")
	if _, err := Parse([]byte(many.String())); err == nil {
		t.Fatal("accepted excessive YAML node count")
	}
}

func TestEmbeddedPackSchemaMatchesPublishedSchema(t *testing.T) {
	embedded, err := schemaFS.ReadFile("schema.json")
	if err != nil {
		t.Fatal(err)
	}
	published, err := os.ReadFile(filepath.Join("..", "..", "docs", "advisory-pack-v1alpha1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(embedded) != string(published) {
		t.Fatal("embedded and published advisory schemas differ")
	}
}
func FuzzParsePack(f *testing.F) {
	f.Add([]byte(validPack))
	f.Add([]byte("api: advisory/v1alpha1\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Parse(b) })
}

func TestPortablePublishedSchema(t *testing.T) {
	embedded, err := os.ReadFile("schema.json")
	if err != nil {
		t.Fatal(err)
	}
	published, err := os.ReadFile("../../docs/advisory-pack-v1alpha1.schema.json")
	if err != nil || string(embedded) != string(published) {
		t.Fatal("published and embedded schemas differ")
	}
	if strings.Contains(string(embedded), "[:cntrl:]") || !strings.Contains(string(embedded), `"not": {"pattern": "[\\x00-\\x1F\\x7F]"}`) {
		t.Fatal("schema lacks portable control-character constraint")
	}
	for _, source := range []struct{ source, review string }{{"iis.w3c", "windows.iis.servicing"}, {"nginx.jsonl", "linux.nginx.servicing"}} {
		base := map[string]any{"api": "advisory/v1alpha1", "id": "test-pack", "version": "1.0.0", "owner": "team", "purpose": "test", "source": source.source, "review": source.review, "checks": []any{map[string]any{"id": "agent", "field": "user_agent", "equals": "ordinary"}}}
		if err := validateSchema(base); err != nil {
			t.Fatalf("valid provider rejected: %s", source.source)
		}
		for _, other := range []string{"windows.iis.servicing", "linux.nginx.servicing"} {
			base["review"] = other
			if (validateSchema(base) == nil) != SupportedProvider(source.source, other) {
				t.Fatal("schema and provider mapping differ")
			}
		}
		base["review"] = source.review
		check := base["checks"].([]any)[0].(map[string]any)
		for _, value := range []string{"hello, /world!", " space allowed ", "café"} {
			check["equals"] = value
			if validateSchema(base) != nil {
				t.Fatal("ordinary text rejected")
			}
		}
		for c := 0; c <= 127; c++ {
			if c > 31 && c != 127 {
				continue
			}
			for _, value := range []string{string(rune(c)) + "x", "x" + string(rune(c)) + "y", "x" + string(rune(c))} {
				check["equals"] = value
				if validateSchema(base) == nil {
					t.Fatalf("control byte %d accepted", c)
				}
			}
		}
	}
}
