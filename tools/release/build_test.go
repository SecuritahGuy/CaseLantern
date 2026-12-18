package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveIsDeterministicAndContainsProvenance(t *testing.T) {
	root := t.TempDir()
	// The examples are listed independently of the packager so a missing path fails this test.
	examples := []string{
		"packs/advisory-training/web-1.0.0.yaml", "reference/README.md", "reference/iis/full.json", "reference/iis/archives.json",
		"reference/evidence/windows-assessment-v1alpha1.json", "reference/case/scope.json", "reference/replay/iis.log",
		"reference/replay/nginx.jsonl", "reference/replay/nginx.expected.json", "reference/tomcat/response-integrity.json", "tools/release/qualify.py",
		"tools/windows/Export-CaseLanternEvidence.ps1",
	}
	inputs := append([]string{".gitignore", "docs/guide.md", "packs/training/pack.yaml",
		"README.md", "CHANGELOG.md", "SECURITY.md", "ROADMAP.md", "go.mod", "go.sum"}, examples...)
	for _, name := range inputs {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("synthetic "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("private-marker.txt\n"), 0600); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	git("init")
	git("add", ".")
	git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgSign=false", "commit", "-m", "synthetic inputs")
	commit := git("rev-parse", "HEAD")
	for _, dir := range []string{"docs", "packs"} {
		if err := os.WriteFile(filepath.Join(root, dir, "private-marker.txt"), []byte("private synthetic marker"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if status := git("status", "--porcelain"); status != "" {
		t.Fatalf("unexpected status %s", status)
	}
	snapshot := filepath.Join(t.TempDir(), "source")
	if err := snapshotCommit(root, snapshot, commit); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(root, "caselantern")
	if err := os.WriteFile(binary, []byte("synthetic executable"), 0700); err != nil {
		t.Fatal(err)
	}
	info := buildInfo{Product: "CaseLantern", Version: "0.6.0", Target: "darwin/arm64", GoVersion: "go version synthetic", SourceCommit: commit, Unsigned: true}
	first, err := makeArchive(snapshot, binary, "caselantern", info)
	if err != nil {
		t.Fatal(err)
	}
	second, err := makeArchive(snapshot, binary, "caselantern", info)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("archive bytes changed across identical packaging")
	}
	zr, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range zr.File {
		seen[f.Name] = true
		if strings.Contains(f.Name, "private-marker") {
			t.Fatalf("ignored file packaged: %s", f.Name)
		}
		if f.Name == "BUILD.json" {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(r)
			r.Close()
			if err != nil || !bytes.Contains(raw, []byte(commit)) {
				t.Fatalf("missing source commit: %s (%v)", raw, err)
			}
		}
		if f.Modified.Year() != 1980 {
			t.Fatalf("non-fixed zip timestamp for %s", f.Name)
		}
		if f.Name == "caselantern" && f.Mode().Perm()&0111 == 0 {
			t.Fatal("native binary lost executable permissions")
		}
	}
	for _, name := range append([]string{"caselantern", "BUILD.json", "docs/guide.md", "packs/training/pack.yaml"}, examples...) {
		if !seen[name] {
			t.Errorf("archive missing %s", name)
		}
	}
}
