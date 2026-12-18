package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaseSafetyEdges(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	scope := filepath.Join(root, "reference/case/scope.json")
	mapping := filepath.Join(root, "packs/advisory-training/web-1.0.0.yaml")
	pack := filepath.Join(root, "packs/iis-training/pack.yaml")
	input := filepath.Join(root, "reference/replay/iis.log")
	base := func(out string) []string {
		return []string{"--scope", scope, "--advisory", mapping, "--pack", "iis-access=" + pack, "--input", "iis-access=" + input, "--out", out, "--analysis-time", "2026-12-17T00:00:00Z"}
	}
	t.Run("preexisting sentinel", func(t *testing.T) {
		out := filepath.Join(tmp, "existing")
		if err := os.Mkdir(out, 0700); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(out, "sentinel")
		if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		if got := runCaseReplay(base(out)); got != 3 {
			t.Fatalf("exit %d", got)
		}
		b, err := os.ReadFile(sentinel)
		if err != nil || string(b) != "keep" {
			t.Fatal("sentinel changed")
		}
	})
	t.Run("late write failure", func(t *testing.T) {
		out := filepath.Join(tmp, "late")
		old := writeCaseFile
		writeCaseFile = func(path string, b []byte) error {
			if strings.HasSuffix(path, "case.html") {
				return errors.New("simulated write failure")
			}
			return old(path, b)
		}
		defer func() { writeCaseFile = old }()
		if got := runCaseReplay(base(out)); got != 3 {
			t.Fatalf("exit %d", got)
		}
		if _, err := os.Lstat(out); !os.IsNotExist(err) {
			t.Fatal("partial case remains")
		}
	})
	t.Run("equals filename", func(t *testing.T) {
		p := filepath.Join(tmp, "source=copy.log")
		b, err := os.ReadFile(input)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		args := base(filepath.Join(tmp, "equals"))
		for i := range args {
			if args[i] == "iis-access="+input {
				args[i] = "iis-access=" + p
			}
		}
		if got := runCaseReplay(args); got != 0 {
			t.Fatalf("exit %d", got)
		}
	})
	t.Run("duplicate singleton and bounds", func(t *testing.T) {
		for i, extra := range [][]string{{"--scope", scope}, {"--max-records", "10001"}, {"--max-records", "-1"}} {
			if got := runCaseReplay(append(base(filepath.Join(tmp, "bad", string(rune('a'+i)))), extra...)); got != 2 {
				t.Fatalf("exit %d", got)
			}
		}
	})
	t.Run("escaped HTML", func(t *testing.T) {
		var b bytes.Buffer
		alias := "<script>alert(1)</script>"
		if err := casePage.Execute(&b, caseSummary{CaseID: alias, Rows: []caseRow{{AssetAlias: &alias}}}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "<script>") || !strings.Contains(b.String(), "&lt;script&gt;") {
			t.Fatal("HTML not escaped")
		}
	})
}
