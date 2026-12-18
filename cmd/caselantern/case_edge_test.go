package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

func TestCaseMixedFailurePrecedence(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	binary := filepath.Join(tmp, "case-cli")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if b, e := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); e != nil {
		t.Fatalf("build: %v %s", e, b)
	}
	path := func(s string) string { return filepath.Join(root, filepath.FromSlash(s)) }
	scope := path("reference/case/scope.json")
	mapping := path("packs/advisory-training/web-1.0.0.yaml")
	missing := filepath.Join(tmp, "secret-absent")
	goodInput := path("reference/replay/iis.log")
	wrongPack := path("packs/nginx-training/pack-v0.2.0.yaml")
	cases := []struct {
		name       string
		args       []string
		code       int
		diagnostic string
	}{
		{"invalid assignment before missing pack", []string{"--pack", "iis-access=" + missing, "--input", "iis-access=" + goodInput, "--pack", "unknown=" + missing, "--input", "unknown=" + missing}, 2, "case_assignment_rejected"},
		{"first mapping missing before later bad binding", []string{"--pack", "nginx-access=" + wrongPack, "--input", "nginx-access=" + missing, "--pack", "iis-access=" + missing, "--input", "iis-access=" + missing}, 3, "pack_io_error"},
		{"first mapping bad binding before later missing", []string{"--pack", "nginx-access=" + missing, "--input", "nginx-access=" + missing, "--pack", "iis-access=" + wrongPack, "--input", "iis-access=" + missing}, 2, "advisory_binding_rejected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for n := 0; n < 3; n++ {
				out := filepath.Join(tmp, fmt.Sprintf("%s-%d", strings.ReplaceAll(tc.name, " ", "-"), n))
				args := append([]string{"case", "replay", "--scope", scope, "--advisory", mapping, "--out", out}, tc.args...)
				b, e := exec.Command(binary, args...).CombinedOutput()
				var ex *exec.ExitError
				if !errors.As(e, &ex) || ex.ExitCode() != tc.code || string(b) != tc.diagnostic+"\n" {
					t.Fatalf("result %q %v", b, e)
				}
				if _, e = os.Lstat(out); !os.IsNotExist(e) {
					t.Fatal("failed case left output")
				}
				if bytes.Contains(b, []byte(missing)) || bytes.Contains(b, []byte(root)) {
					t.Fatal("path leaked")
				}
			}
		})
	}
}

func TestCaseDoesNotPublishRawEvidence(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	secret := "sensitive-marker-8cba97"
	logpath := filepath.Join(tmp, "private-source.log")
	evidence := "#Fields: date time cs-uri-stem\n2026-12-16 01:42:19 /" + secret + "\n"
	if err = os.WriteFile(logpath, []byte(evidence), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(tmp, "out")
	args := []string{"--scope", filepath.Join(root, "reference/case/scope.json"), "--advisory", filepath.Join(root, "packs/advisory-training/web-1.0.0.yaml"), "--pack", "iis-access=" + filepath.Join(root, "packs/iis-training/pack.yaml"), "--input", "iis-access=" + logpath, "--out", out, "--analysis-time", "2026-12-17T00:00:00Z"}
	if code := runCaseReplay(args); code != 0 {
		t.Fatalf("exit %d", code)
	}
	err = filepath.WalkDir(out, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte(logpath)) {
			return errors.New("raw evidence or path leaked")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
