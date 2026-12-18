package advisory

import (
	"bytes"
	"os"
	"testing"
)

func TestPublishedVersionSchemaMatchesEmbedded(t *testing.T) {
	b, e := os.ReadFile("../../docs/version-advisory-v1alpha1.schema.json")
	if e != nil || !bytes.Equal(b, versionSchemaBytes) {
		t.Fatal("published schema differs")
	}
}
func TestNodeVersionPackBoundaries(t *testing.T) {
	b, e := os.ReadFile("../../packs/node-cve-2026-143945/pack.yaml")
	if e != nil {
		t.Fatal(e)
	}
	p, e := ParseVersionPack(b)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		v    string
		want bool
	}{{"v22.21.0", false}, {"24.12.0", false}, {"26.0.0", true}, {"26.15.0", true}, {"26.15.1", false}, {"26.16.0", false}, {"27.0.0-alpha", true}, {"27.0.0-alpha.0.3.0", true}, {"27.0.0-alpha.0.4.0", false}, {"27.0.0", false}} {
		t.Run(tc.v, func(t *testing.T) {
			got, e := p.Matches(tc.v)
			if e != nil || got != tc.want {
				t.Fatalf("got %t %v", got, e)
			}
		})
	}
}
func TestVersionOrderingAndStrictness(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"1.2.3", "1.2.4", -1}, {"1.2.3-rc.10", "1.2.3-rc.2", 1}, {"1.2.3-alpha", "1.2.3", -1}, {"1.2.3+one", "1.2.3+two", 0}, {"999999999999999999999999.0.0", "2.0.0", 1}, {"1.0.0-1", "1.0.0-a", -1}}
	for _, tc := range cases {
		got, e := CompareVersions(tc.a, tc.b)
		if e != nil || (got < 0 && tc.want >= 0) || (got > 0 && tc.want <= 0) || (got == 0 && tc.want != 0) {
			t.Errorf("compare %q %q = %d %v", tc.a, tc.b, got, e)
		}
	}
	for _, v := range []string{"1.2", "01.2.3", "1.2.3-01", "1.2.3-", "1.2.3\nextra", "v1.2.3;echo"} {
		if _, e := CompareVersions(v, "1.2.3"); e == nil {
			t.Errorf("accepted %q", v)
		}
	}
}
func TestVersionPackRejectsUnsafeDefinitions(t *testing.T) {
	b, e := os.ReadFile("../../packs/node-cve-2026-143945/pack.yaml")
	if e != nil {
		t.Fatal(e)
	}
	for name, x := range map[string][]byte{"duplicate": bytes.Replace(b, []byte("product: nodejs"), []byte("product: nodejs\nproduct: nodejs"), 1), "unknown": append(append([]byte{}, b...), []byte("command: malicious\n")...), "reversed": bytes.Replace(b, []byte("26.15.1"), []byte("25.0.0"), 1), "alias": bytes.Replace(b, []byte("nodejs"), []byte("&a nodejs"), 1), "multiple": append(append([]byte{}, b...), []byte("\n---\na: b\n")...)} {
		t.Run(name, func(t *testing.T) {
			if _, e := ParseVersionPack(x); e == nil {
				t.Fatal("accepted invalid definition")
			}
		})
	}
}
