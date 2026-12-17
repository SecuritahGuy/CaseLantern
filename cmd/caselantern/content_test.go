package main

import (
	"path/filepath"
	"testing"
)

func TestContentVerifyCommandRejectsUntrustedInput(t *testing.T) {
	root := t.TempDir()
	bundle := filepath.Join(root, "bundle.zip")
	trust := filepath.Join(root, "trust.json")
	if code := run([]string{"content", "verify", "--bundle", bundle, "--trust", trust, "--now", "2026-12-16T12:00:00Z"}); code != 2 {
		t.Fatalf("invalid content bundle exit=%d, want 2", code)
	}
	if code := run([]string{"content", "validate"}); code != 2 {
		t.Fatalf("unknown content command exit=%d, want 2", code)
	}
}
