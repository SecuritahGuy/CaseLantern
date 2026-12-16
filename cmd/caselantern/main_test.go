package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCLIImportAndNoOverwrite(t *testing.T) {
	d := t.TempDir()
	out := filepath.Join(d, "result")
	if code := run([]string{"import", "--input", "../../reference/iis/full.json", "--out", out}); code != 0 {
		t.Fatalf("import exit %d", code)
	}
	for _, name := range []string{"report.json", "report.html"} {
		if _, e := os.Stat(filepath.Join(out, name)); e != nil {
			t.Fatal(e)
		}
	}
	marker := filepath.Join(out, "marker")
	if e := os.WriteFile(marker, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if code := run([]string{"import", "--input", "../../reference/iis/full.json", "--out", out}); code != 3 {
		t.Fatalf("overwrite exit %d", code)
	}
	got, e := os.ReadFile(marker)
	if e != nil || string(got) != "keep" {
		t.Fatal("existing marker changed")
	}
}

func TestCLIMalformedInputHasNoSuccessfulOutput(t *testing.T) {
	d := t.TempDir()
	out := filepath.Join(d, "reject")
	if code := run([]string{"import", "--input", "../../reference/iis/unknown.json", "--out", out}); code != 2 {
		t.Fatalf("unknown schema exit %d", code)
	}
	if _, e := os.Stat(out); !os.IsNotExist(e) {
		t.Fatal("created output for malformed input")
	}
	if code := run([]string{"import", "--input", "../../reference/iis/duplicate.json", "--out", out}); code != 2 {
		t.Fatalf("duplicate key exit %d", code)
	}
	if _, e := os.Stat(out); !os.IsNotExist(e) {
		t.Fatal("created output for duplicate keys")
	}
}

func TestCLIInputFilesystemFailureUsesIOExitCode(t *testing.T) {
	d := t.TempDir()
	if code := run([]string{"import", "--input", filepath.Join(d, "missing.json"), "--out", filepath.Join(d, "out")}); code != 3 {
		t.Fatalf("missing input exit %d, want 3", code)
	}
}

func TestCLIRejectsInputSymlink(t *testing.T) {
	d := t.TempDir()
	link := filepath.Join(d, "link.json")
	if e := os.Symlink("../../reference/iis/full.json", link); e != nil {
		t.Skipf("symlink unavailable: %v", e)
	}
	out := filepath.Join(d, "out")
	if code := run([]string{"import", "--input", link, "--out", out}); code != 2 {
		t.Fatalf("symlink exit %d", code)
	}
	if _, e := os.Stat(out); !os.IsNotExist(e) {
		t.Fatal("created output for symlink input")
	}
}
