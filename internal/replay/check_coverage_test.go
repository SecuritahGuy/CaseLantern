package replay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/report"
)

func TestReplayCheckEvidenceAndProvenance(t *testing.T) {
	cases := []struct {
		pack, input, review          string
		rows, ip, ua, ipHits, uaHits int
		lines                        []int
	}{
		{"../../packs/iis-training/pack.yaml", "../../reference/replay/iis.log", "windows.iis.servicing", 6, 6, 3, 2, 1, []int{5, 9}},
		{"../../packs/nginx-training/pack-v0.1.0.yaml", "../../reference/replay/nginx.jsonl", "linux.nginx.servicing", 2, 2, 2, 1, 1, []int{1}},
		{"../../packs/nginx-training/pack-v0.2.0.yaml", "../../reference/replay/nginx.jsonl", "linux.nginx.servicing", 2, 2, 2, 1, 1, []int{1, 2}},
	}
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T04:00:00Z")
	for _, tc := range cases {
		t.Run(filepath.Base(tc.pack), func(t *testing.T) {
			p, err := advisory.Load(tc.pack)
			if err != nil {
				t.Fatal(err)
			}
			for _, capN := range []int{0, 1, 10000} {
				r, err := Process(tc.input, p, start, end, capN)
				if err != nil {
					t.Fatal(err)
				}
				rep := BuildReport(r, p, start, end, time.Now())
				if rep.Replay.Review != tc.review || rep.Replay.PackSHA256 != p.SHA256 || rep.Replay.InputSHA256 != r.Digest || len(rep.Replay.Checks) != 2 {
					t.Fatal("missing replay provenance")
				}
				for i, want := range []struct{ available, hits int }{{tc.ip, tc.ipHits}, {tc.ua, tc.uaHits}} {
					c := rep.Replay.Checks[i]
					if c.InWindow != tc.rows || c.Assessable != want.available || c.Unavailable != tc.rows-want.available || c.Hits != want.hits {
						t.Fatalf("check coverage differs: %+v", c)
					}
					found := false
					for _, m := range rep.Metrics {
						if m.Field == "assessable_"+c.ID {
							found = true
							if m.Numerator != want.available || m.Denominator != tc.rows {
								t.Fatal("assessable metric differs")
							}
						}
					}
					if !found {
						t.Fatal("assessable metric missing")
					}
				}
				if len(r.Records) != min(capN, len(tc.lines)) || r.TotalMatches != len(tc.lines) {
					t.Fatal("cap changed totals")
				}
				for i, record := range r.Records {
					if record.Line != tc.lines[i] {
						t.Fatal("line reference differs")
					}
				}
				dir := t.TempDir()
				if err := report.Write(dir, rep); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(dir, "report.json"))
				if err != nil {
					t.Fatal(err)
				}
				validateReplayJSONSchema(t, data)
				html, err := os.ReadFile(filepath.Join(dir, "report.html"))
				if err != nil {
					t.Fatal(err)
				}
				for _, want := range []string{p.SHA256, r.Digest, tc.review, "Assessable", "Unavailable", "training-peer", "training-agent"} {
					if !strings.Contains(string(html), want) {
						t.Fatal("HTML missing provenance or check coverage")
					}
				}
			}
		})
	}
}

func TestReplayRejectsCrossedProviderBeforeOpeningInput(t *testing.T) {
	p := fixturePack(t)
	p.Definition.Review = "linux.nginx.servicing"
	if _, err := Process("/does/not/exist", p, time.Now(), time.Now(), 1); err != ErrLog {
		t.Fatal("invalid provider was not rejected first")
	}
}

func TestAssessableDistinguishesMissingAndDifferent(t *testing.T) {
	p := fixturePack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T01:00:00Z")
	for _, tc := range []struct {
		name, row              string
		ip, ua, ipHits, uaHits int
	}{
		{"missing-agent", "192.0.2.1 -", 1, 0, 0, 0},
		{"different-agent", "192.0.2.1 OtherAgent", 1, 1, 0, 0},
		{"missing-ip", "- TrainingClient/1.0", 0, 1, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sample.log")
			if err := os.WriteFile(path, []byte("#Fields: date time c-ip cs(User-Agent)\n2026-12-16 00:10:00 "+tc.row+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			r, err := Process(path, p, start, end, 10)
			if err != nil {
				t.Fatal(err)
			}
			rep := BuildReport(r, p, start, end, start)
			for i, want := range []struct{ available, hits int }{{tc.ip, tc.ipHits}, {tc.ua, tc.uaHits}} {
				c := rep.Replay.Checks[i]
				if c.Assessable != want.available || c.Hits != want.hits || c.Unavailable != 1-want.available {
					t.Fatal("missing and different fields conflated")
				}
			}
		})
	}
	path := filepath.Join(t.TempDir(), "empty.log")
	if err := os.WriteFile(path, []byte("#Fields: date time c-ip cs(User-Agent)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Process(path, p, start, end, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range BuildReport(r, p, start, end, start).Replay.Checks {
		if c.Ratio != "unavailable" {
			t.Fatal("empty window ratio is not unavailable")
		}
	}
}
