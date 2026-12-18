package advisory

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMapSchemaParityAndStrictYAML(t *testing.T) {
	doc, err := os.ReadFile("../../docs/advisory-map-v1alpha1.schema.json")
	if err != nil || !bytes.Equal(doc, mapSchemaBytes) {
		t.Fatal("map schemas differ")
	}
	valid, err := os.ReadFile("testdata/advisory-map/maps/web-1.0.0.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMap(valid)
	if err != nil || len(m.Mappings) != 2 {
		t.Fatal("valid map rejected")
	}
	for name, body := range map[string][]byte{
		"duplicate":    append(bytes.Clone(valid), []byte("\nrevision: 2.0.0\n")...),
		"alias":        bytes.Replace(valid, []byte("revision: 1.0.0"), []byte("revision: *x"), 1),
		"anchor":       bytes.Replace(valid, []byte("revision: 1.0.0"), []byte("revision: &x 1.0.0"), 1),
		"tag":          bytes.Replace(valid, []byte("revision: 1.0.0"), []byte("revision: !!str 1.0.0"), 1),
		"multi":        append(bytes.Clone(valid), []byte("\n---\napi: bad\n")...),
		"invalid-utf8": append(bytes.Clone(valid), 0xff),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseMap(body); err == nil {
				t.Fatal("invalid map accepted")
			}
		})
	}
	changed := append(bytes.Clone(valid), []byte("# different comment\n")...)
	m2, err := ParseMap(changed)
	if err != nil || m2.SHA256 == m.SHA256 || m2.AdvisoryID != m.AdvisoryID || m2.Revision != m.Revision {
		t.Fatal("comment digest identity differs")
	}
	pack, err := Load("../../packs/iis-training/pack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	renamed := filepath.Join(t.TempDir(), "renamed.yaml")
	packBytes, err := os.ReadFile("../../packs/iis-training/pack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(renamed, packBytes, 0600); err != nil {
		t.Fatal(err)
	}
	same, err := Load(renamed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Bind(same); err != nil {
		t.Fatal("renamed bytes rejected")
	}
	altered, err := Parse(append(packBytes, '\n'))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Bind(altered); err == nil {
		t.Fatal("changed bytes accepted")
	}
	if _, err = m.Bind(pack); err != nil {
		t.Fatal("expected binding failed")
	}
}

func TestMapMappingCount(t *testing.T) {
	for _, count := range []int{32, 33} {
		var b strings.Builder
		b.WriteString("api: advisory-map/v1alpha1\nadvisory_id: CL-TEST\nrevision: 1.0.0\nmappings:\n")
		for i := 0; i < count; i++ {
			fmt.Fprintf(&b, "- id: entry-%d\n  source: iis.w3c\n  review: windows.iis.servicing\n  pack_id: pack-%d\n  pack_version: 1.0.0\n  pack_sha256: \"%064x\"\n", i, i, i)
		}
		_, err := ParseMap([]byte(b.String()))
		if (err == nil) != (count == 32) {
			t.Fatalf("mapping count %d rejected incorrectly", count)
		}
	}
}
