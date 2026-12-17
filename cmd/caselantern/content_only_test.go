package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContentOnlyReplayVariants(t *testing.T) {
	for _, tc := range []struct{ name, source, review, log string }{
		{"iis", "iis.w3c", "windows.iis.servicing", "#Fields: date time c-ip cs(User-Agent)\n2026-12-16 00:00:00 192.0.2.1 Alpha\n2026-12-16 00:01:00 192.0.2.2 Beta\n"},
		{"nginx", "nginx.jsonl", "linux.nginx.servicing", "{\"time_iso8601\":\"2026-12-16T00:00:00Z\",\"remote_addr\":\"192.0.2.1\",\"http_user_agent\":\"Alpha\"}\n{\"time_iso8601\":\"2026-12-16T00:01:00Z\",\"remote_addr\":\"192.0.2.2\",\"http_user_agent\":\"Beta\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			log := filepath.Join(root, "input")
			if err := os.WriteFile(log, []byte(tc.log), 0600); err != nil {
				t.Fatal(err)
			}
			var inputDigest, packDigest string
			for i, value := range []string{"Alpha", "Beta"} {
				pack := fmt.Sprintf("api: advisory/v1alpha1\nid: synthetic\nversion: \"0.1.%d\"\nowner: team\npurpose: training\nsource: %s\nchecks:\n  - id: agent\n    field: user_agent\n    equals: %q\nreview: %s\n", i, tc.source, value, tc.review)
				path := filepath.Join(root, fmt.Sprintf("pack-%d.yaml", i))
				if err := os.WriteFile(path, []byte(pack), 0600); err != nil {
					t.Fatal(err)
				}
				out := filepath.Join(root, fmt.Sprintf("out-%d", i))
				args := []string{"replay", "--pack", path, "--input", log, "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-16T01:00:00Z", "--out", out}
				if c := run(args); c != 0 {
					t.Fatalf("replay exit %d", c)
				}
				r := readTomcatWorkflow(t, out)
				if r.Replay == nil || len(r.Replay.Checks) != 1 || r.Replay.Checks[0].Assessable != 2 || r.Replay.Checks[0].Hits != 1 || len(r.Findings) != 1 || *r.Findings[0].Line != i+1+func() int {
					if tc.name == "iis" {
						return 1
					}
					return 0
				}() {
					t.Fatal("content-only replay mismatch")
				}
				if i == 0 {
					inputDigest = r.Replay.InputSHA256
					packDigest = r.Replay.PackSHA256
				} else if inputDigest != r.Replay.InputSHA256 || packDigest == r.Replay.PackSHA256 {
					t.Fatal("pack or input identity mismatch")
				}
				for _, invalid := range []string{
					strings.Replace(pack, "field: user_agent", "field: unsupported", 1),
					strings.Replace(pack, "equals:", "contains:", 1),
					strings.Replace(pack, "source: "+tc.source, "source: unsupported", 1),
					strings.Replace(pack, "review: "+tc.review, "review: invalid.review", 1),
				} {
					bad := filepath.Join(root, "invalid.yaml")
					if err := os.WriteFile(bad, []byte(invalid), 0600); err != nil {
						t.Fatal(err)
					}
					badOut := filepath.Join(root, "invalid-output")
					if c := run([]string{"replay", "--pack", bad, "--input", log, "--start", "2026-12-16T00:00:00Z", "--end", "2026-12-16T01:00:00Z", "--out", badOut}); c != 2 {
						t.Fatal("invalid definition accepted")
					}
					if _, err := os.Stat(badOut); !os.IsNotExist(err) {
						t.Fatal("invalid pack created output")
					}
				}
			}
		})
	}
}
