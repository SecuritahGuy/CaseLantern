package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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

func TestCLIValidateAndReplayCap(t *testing.T) {
	if code := run([]string{"validate", "--pack", "../../packs/iis-training/pack.yaml"}); code != 0 {
		t.Fatalf("validate exit %d", code)
	}
	d := t.TempDir()
	out := filepath.Join(d, "replay")
	args := []string{"replay", "--pack", "../../packs/iis-training/pack.yaml", "--input", "../../reference/replay/iis.log", "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-16T04:00:00Z", "--analysis-time", "2026-12-16T12:00:00Z", "--max-records", "1", "--out", out}
	if code := run(args); code != 0 {
		t.Fatalf("replay exit %d", code)
	}
	b, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"total_match_records": 2`, `"retained_match_records": 1`, `"omitted_match_records": 1`, `"total_check_hits": 3`, `"line": 5`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("report missing %s", want)
		}
	}
	if strings.Contains(string(b), "/private") || strings.Contains(string(b), "TrainingClient") {
		t.Fatal("raw log data leaked into report")
	}
	before := append([]byte(nil), b...)
	if code := run(args); code != 3 {
		t.Fatalf("replay output conflict exit %d", code)
	}
	after, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing report changed on output conflict")
	}
}

func TestCLIRejectsPackBeforeCreatingReplayOutput(t *testing.T) {
	d := t.TempDir()
	out := filepath.Join(d, "out")
	code := run([]string{"replay", "--pack", "../../reference/replay/iis.yaml", "--input", filepath.Join(d, "does-not-exist.log"), "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-16T04:00:00Z", "--out", out})
	if code != 2 {
		t.Fatalf("invalid pilot pack exit %d", code)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("created output for invalid pack")
	}
}

func TestCLINGINSCustomJSONLinesReplay(t *testing.T) {
	d := t.TempDir()
	out := filepath.Join(d, "nginx")
	args := []string{"replay", "--pack", "../../packs/nginx-training/pack-v0.1.0.yaml", "--input", "../../reference/replay/nginx.jsonl", "--start", "2026-12-16T01:42:19Z", "--end", "2026-12-16T03:00:00Z", "--analysis-time", "2026-12-16T04:00:00Z", "--out", out}
	if code := run(args); code != 0 {
		t.Fatalf("NGINX replay exit %d", code)
	}
	b, err := os.ReadFile(filepath.Join(out, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"input_format": "nginx.jsonl"`, `"source_kind": "nginx_jsonl_replay"`, `"event_time": "2026-12-16T01:42:19Z"`, `"total_check_hits": 2`, `"line": 1`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("NGINX report missing %s", want)
		}
	}
}
