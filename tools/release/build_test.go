package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveIsDeterministicAndContainsProvenance(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"README.md", "CHANGELOG.md", "SECURITY.md", "ROADMAP.md", "go.mod", "go.sum", "docs/guide.md", "packs/training/pack.yaml"} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("synthetic "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(root, "caselantern")
	if err := os.WriteFile(binary, []byte("synthetic executable"), 0700); err != nil {
		t.Fatal(err)
	}
	info := buildInfo{Product: "CaseLantern", Version: "0.5.0", Target: "darwin/arm64", GoVersion: "go version synthetic", SourceCommit: "synthetic-commit", Unsigned: true}
	first, err := makeArchive(root, binary, "caselantern", info)
	if err != nil {
		t.Fatal(err)
	}
	second, err := makeArchive(root, binary, "caselantern", info)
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
		if f.Modified.Year() != 1980 {
			t.Fatalf("non-fixed zip timestamp for %s", f.Name)
		}
		if f.Name == "caselantern" && f.Mode().Perm()&0111 == 0 {
			t.Fatal("native binary lost executable permissions")
		}
	}
	for _, name := range []string{"caselantern", "BUILD.json", "docs/guide.md", "packs/training/pack.yaml"} {
		if !seen[name] {
			t.Errorf("archive missing %s", name)
		}
	}
}
