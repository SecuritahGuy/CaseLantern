package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/SecuritahGuy/caselantern/internal/report"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "--version" && os.Getenv("CASELANTERN_TEST_NODE") != "" {
		if os.Getenv("NODE_OPTIONS") != "" {
			os.Exit(4)
		}
		if os.Getenv("CASELANTERN_TEST_NODE") == "fail" {
			os.Exit(1)
		}
		_, _ = os.Stdout.WriteString(os.Getenv("CASELANTERN_TEST_NODE") + "\n")
		os.Exit(0)
	}
	os.Exit(m.Run())
}
func TestNodeScanCLI(t *testing.T) {
	t.Setenv("NODE_OPTIONS", "--require=untrusted.js")
	tmp := t.TempDir()
	cli := filepath.Join(tmp, "cli")
	if runtime.GOOS == "windows" {
		cli += ".exe"
	}
	if out, e := exec.Command("go", "build", "-o", cli, ".").CombinedOutput(); e != nil {
		t.Fatalf("build: %v %s", e, out)
	}
	node, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	pack, e := filepath.Abs("../../packs/node-cve-2026-143945/pack.yaml")
	if e != nil {
		t.Fatal(e)
	}
	schemaBytes, e := os.ReadFile("../../docs/advisory-report-v1alpha1.schema.json")
	if e != nil {
		t.Fatal(e)
	}
	schemaDoc, e := jsonschema.UnmarshalJSON(bytes.NewReader(schemaBytes))
	if e != nil {
		t.Fatal(e)
	}
	compiler := jsonschema.NewCompiler()
	if e = compiler.AddResource("urn:test-report", schemaDoc); e != nil {
		t.Fatal(e)
	}
	schema, e := compiler.Compile("urn:test-report")
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name, version, status string
		exit                  int
	}{{"affected", "v26.15.0", "within_affected_range", 0}, {"fixed", "v26.15.1", "outside_listed_ranges", 0}, {"alpha", "v27.0.0-alpha.0.3.0", "within_affected_range", 0}, {"other", "v24.12.0", "outside_listed_ranges", 0}, {"bad", "not-version", "", 2}, {"failure", "fail", "", 3}, {"large", strings.Repeat("a", 300), "", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(tmp, tc.name)
			cmd := exec.Command(cli, "scan", "node", "--pack", pack, "--node", node, "--out", out)
			cmd.Env = append(os.Environ(), "CASELANTERN_TEST_NODE="+tc.version)
			msg, e := cmd.CombinedOutput()
			code := 0
			if e != nil {
				if x, ok := e.(*exec.ExitError); ok {
					code = x.ExitCode()
				} else {
					t.Fatal(e)
				}
			}
			if code != tc.exit {
				t.Fatalf("exit %d expected %d: %s", code, tc.exit, msg)
			}
			if strings.Contains(string(msg), node) || strings.Contains(string(msg), pack) {
				t.Fatal("path leaked")
			}
			if code != 0 {
				if _, e := os.Stat(out); !os.IsNotExist(e) {
					t.Fatal("failed scan left output")
				}
				return
			}
			b, e := os.ReadFile(filepath.Join(out, "report.json"))
			if e != nil {
				t.Fatal(e)
			}
			var document any
			if e = json.Unmarshal(b, &document); e != nil {
				t.Fatal(e)
			}
			if e = schema.Validate(document); e != nil {
				t.Fatalf("report schema: %v", e)
			}
			var r report.Report
			if e = json.Unmarshal(b, &r); e != nil {
				t.Fatal(e)
			}
			if r.Catalog["version_result"] != tc.status || r.Incident != "undetermined" || r.Applicability != "unknown" {
				t.Fatalf("unexpected report %+v", r.Catalog)
			}
			if (tc.status == "within_affected_range") != (len(r.Findings) == 1) {
				t.Fatal("finding mismatch")
			}
			html, e := os.ReadFile(filepath.Join(out, "report.html"))
			if e != nil || !strings.Contains(string(html), tc.status) {
				t.Fatal("HTML missing result")
			}
			if strings.Contains(string(b), node) {
				t.Fatal("raw path leaked")
			}
		})
	}
	cmd := exec.Command(cli, "validate", "--pack", pack)
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("validate: %v %s", e, b)
	}
}
