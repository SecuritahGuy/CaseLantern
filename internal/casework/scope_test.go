package casework

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestScopeStrictness(t *testing.T) {
	base, err := os.ReadFile("testdata/scopes/both.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../docs/case-scope-v1alpha1.schema.json")
	if err != nil || !bytes.Equal(doc, scopeSchema) {
		t.Fatal("published and embedded schemas differ")
	}
	cases := map[string][]byte{"duplicate": bytes.Replace(base, []byte(`"case_id":`), []byte(`"case_id":"first", "case_id":`), 1), "oversize": append(append([]byte{}, base...), bytes.Repeat([]byte(" "), 65537)...), "trailing": append(append([]byte{}, base...), []byte(" {}")...), "invalid utf8": append(append([]byte{}, base...), 0xff)}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "scope.json")
			if err := os.WriteFile(p, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadScope(p); err != ErrInvalid {
				t.Fatalf("got %v", err)
			}
		})
	}
}
