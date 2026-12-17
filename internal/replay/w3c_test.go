package replay

import (
	"bufio"
	"bytes"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/report"
)

func fixturePack(t *testing.T) advisory.Pack {
	t.Helper()
	p, e := advisory.Load("../../packs/iis-training/pack.yaml")
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestIISReplayAcceptanceAndCap(t *testing.T) {
	p := fixturePack(t)
	start, end, e := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T04:00:00Z")
	if e != nil {
		t.Fatal(e)
	}
	results := make(map[int]Result)
	for _, capN := range []int{10, 1} {
		r, e := Process("../../reference/replay/iis.log", p, start, end, capN)
		if e != nil {
			t.Fatal(e)
		}
		if r.InWindow != 6 || r.Outside != 1 || r.Malformed != 0 || r.TotalMatches != 2 || r.TotalHits != 3 {
			t.Fatalf("unexpected result: %+v", r)
		}
		if len(r.Records) != (func() int {
			if capN == 1 {
				return 1
			}
			return 2
		})() {
			t.Fatalf("retained records: %d", len(r.Records))
		}
		if capN == 1 && r.Records[0].Line != 5 {
			t.Fatalf("line reference: %+v", r.Records[0])
		}
		if r.IPPresent != 6 || r.UAPresent != 3 {
			t.Fatalf("coverage counts: %+v", r)
		}
		results[capN] = r
	}
	if results[10].Digest != results[1].Digest || results[10].TotalMatches != results[1].TotalMatches || results[10].TotalHits != results[1].TotalHits || results[10].InWindow != results[1].InWindow {
		t.Fatal("retention cap changed scan totals or digest")
	}
	r, e := Process("../../reference/replay/iis.log", p, start, end, 1)
	if e != nil {
		t.Fatal(e)
	}
	rep := BuildReport(r, p, start, end, time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	if rep.Coverage != "partial" || rep.Incident != "review_required" || rep.Replay.OmittedMatchRecords != 1 || rep.Replay.TotalCheckHits != 3 {
		t.Fatalf("report: %+v", rep)
	}
	dir := t.TempDir()
	if e = report.Write(dir, rep); e != nil {
		t.Fatal(e)
	}
	html, e := os.ReadFile(filepath.Join(dir, "report.html"))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(html), "/support") || strings.Contains(string(html), "TrainingClient") {
		t.Fatal("sensitive log value leaked into HTML")
	}
	jsonReport, e := os.ReadFile(filepath.Join(dir, "report.json"))
	if e != nil {
		t.Fatal(e)
	}
	validateReplayJSONSchema(t, jsonReport)
}

func TestMissingW3CFieldIsVisibleAsIncompleteCoverage(t *testing.T) {
	p := fixturePack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T01:00:00Z")
	data := "#Fields: date time cs-uri-stem c-ip\n2026-12-16 00:10:00 /resource 192.0.2.44\n"
	path := filepath.Join(t.TempDir(), "missing-field.log")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Process(path, p, start, end, 5)
	if err != nil {
		t.Fatal(err)
	}
	rep := BuildReport(r, p, start, end, start)
	if r.InWindow != 1 || r.IPPresent != 1 || r.UAPresent != 0 || rep.Coverage != "partial" || r.TotalHits != 1 {
		t.Fatalf("missing field was not represented: %+v %+v", r, rep)
	}
}

func TestTypedMatcherPreservesAllCheckIDsInPackOrder(t *testing.T) {
	p := fixturePack(t)
	matcher := NewMatcher(p)
	ip, err := netip.ParseAddr("::ffff:192.0.2.44")
	if err != nil {
		t.Fatal(err)
	}
	hits := matcher.Match(ip.Unmap(), "TrainingClient/1.0")
	if strings.Join(hits, ",") != "training-peer,training-agent" {
		t.Fatalf("checks: %v", hits)
	}
	if got := matcher.Match(netip.Addr{}, "trainingclient/1.0"); len(got) != 0 {
		t.Fatalf("user agent should match exactly: %v", got)
	}
}
func TestStreamingBoundariesAndInvalidHeaderRecovery(t *testing.T) {
	p := fixturePack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00-05:00", "2026-12-16T01:00:00-05:00")
	data := "\ufeff#Fields: date time c-ip cs-uri-stem cs(User-Agent)\r\n2026-12-16 05:00:00 192.0.2.44 /x TrainingClient/1.0\r\n#Fields: date time bad\r\n2026-12-16\r\n#Fields: date time c-ip cs-uri-stem cs(User-Agent)\r\n2026-12-16 06:00:00 ::ffff:192.0.2.44 /x TrainingClient/1.0\r\n"
	f := filepath.Join(t.TempDir(), "iis.log")
	if e := os.WriteFile(f, []byte(data), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := Process(f, p, start, end, 10)
	if e != nil {
		t.Fatal(e)
	}
	if r.InWindow != 2 || r.TotalHits != 4 || r.InvalidLayout != 1 || r.TotalMatches != 2 {
		t.Fatalf("boundary/recovery: %+v", r)
	}
}
func TestParseWindowRequiresOffsetAndRejectsInversion(t *testing.T) {
	for _, tc := range [][2]string{{"2026-12-16T00:00:00", "2026-12-16T01:00:00Z"}, {"2026-12-16T02:00:00Z", "2026-12-16T01:00:00Z"}} {
		if _, _, e := ParseWindow(tc[0], tc[1]); e == nil {
			t.Fatalf("accepted %v", tc)
		}
	}
}

func TestInvalidHeaderClearsOldMappingAndRecovery(t *testing.T) {
	p := fixturePack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T01:00:00Z")
	data := "#Fields: date time c-ip cs-uri-stem cs(User-Agent)\n" +
		"2026-12-16 00:01:00 192.0.2.44 /x TrainingClient/1.0\n" +
		"#Fields: date date c-ip\n" +
		"2026-12-16 00:02:00 192.0.2.44\n" +
		"#Fields: date time c-ip cs-uri-stem cs(User-Agent)\n" +
		"2026-12-16 00:03:00 192.0.2.44 /x TrainingClient/1.0\n"
	path := filepath.Join(t.TempDir(), "header.log")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Process(path, p, start, end, 10)
	if err != nil {
		t.Fatal(err)
	}
	if r.InWindow != 2 || r.TotalMatches != 2 || r.HeaderMissing == 0 {
		t.Fatalf("header mapping was reused or recovery failed: %+v", r)
	}
}

func TestNoMatchesCompleteCoverageAndEmptyWindow(t *testing.T) {
	p := fixturePack(t)
	data := "#Fields: date time c-ip cs-uri-stem cs(User-Agent)\n2026-12-16 00:01:00 198.51.100.1 /ok OtherAgent\n"
	path := filepath.Join(t.TempDir(), "no-match.log")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T00:02:00Z")
	r, err := Process(path, p, start, end, 10)
	if err != nil {
		t.Fatal(err)
	}
	rep := BuildReport(r, p, start, end, start)
	if rep.Coverage != "read_as_reported" || rep.Incident != "undetermined" || rep.UniqueRecords != 0 {
		t.Fatalf("no-match report: %+v", rep)
	}
	emptyStart, emptyEnd, _ := ParseWindow("2026-12-16T02:00:00Z", "2026-12-16T03:00:00Z")
	empty, err := Process(path, p, emptyStart, emptyEnd, 10)
	if err != nil {
		t.Fatal(err)
	}
	if empty.InWindow != 0 || BuildReport(empty, p, emptyStart, emptyEnd, emptyStart).Coverage != "unavailable" {
		t.Fatalf("empty window: %+v", empty)
	}
}

func TestMalformedRowsAndInputBytesRemainUnchanged(t *testing.T) {
	p := fixturePack(t)
	data := "#Fields: date time c-ip\n2026-99-99 00:00:00 192.0.2.44\n" + strings.Repeat("x", MaxLineBytes+10) + "\n"
	path := filepath.Join(t.TempDir(), "malformed.log")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(path)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T01:00:00Z")
	r, err := Process(path, p, start, end, 1)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(original, after) || r.InvalidTime != 1 || r.Malformed != 1 || len(r.Digest) != 64 {
		t.Fatalf("malformed handling or input mutation: %+v", r)
	}
}

func TestReadLineEnforcesExactLimitWithAndWithoutNewline(t *testing.T) {
	for _, tc := range []struct {
		data string
		too  bool
	}{{"abc\n", false}, {"abcd\n", true}, {"abcd", true}} {
		_, too, _, err := readLine(bufio.NewReader(strings.NewReader(tc.data)), 3)
		if (err != nil && err != io.EOF) || too != tc.too {
			t.Fatalf("readLine(%q) tooLong=%t err=%v", tc.data, too, err)
		}
	}
}
func TestContentDigestChanges(t *testing.T) {
	p := fixturePack(t)
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T04:00:00Z")
	a := filepath.Join(t.TempDir(), "a")
	b := filepath.Join(t.TempDir(), "b")
	data, _ := os.ReadFile("../../reference/replay/iis.log")
	os.WriteFile(a, data, 0600)
	os.WriteFile(b, append(data, '\n'), 0600)
	ra, e := Process(a, p, start, end, 0)
	if e != nil {
		t.Fatal(e)
	}
	rb, e := Process(b, p, start, end, 0)
	if e != nil {
		t.Fatal(e)
	}
	if ra.Digest == rb.Digest {
		t.Fatal("content changes did not affect digest")
	}
}
func FuzzTokenize(f *testing.F) {
	f.Add(`2026-12-16 00:00:00 /x "Agent Name"`)
	f.Add(`broken "quote`)
	f.Fuzz(func(t *testing.T, s string) { _, _ = tokenize(s) })
}

func FuzzW3CReplayParser(f *testing.F) {
	f.Add([]byte("#Fields: date time c-ip cs-uri-stem cs(User-Agent)\n2026-12-16 00:00:00 192.0.2.44 /x Agent\n"))
	f.Add([]byte("#Fields: date date c-ip\n"))
	pack, err := advisory.Load("../../packs/iis-training/pack.yaml")
	if err != nil {
		f.Fatal(err)
	}
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T01:00:00Z")
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		path := filepath.Join(t.TempDir(), "fuzz.log")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		_, _ = Process(path, pack, start, end, 5)
	})
}

func BenchmarkReplayW3C100K(b *testing.B) {
	pack, err := advisory.Load("../../packs/iis-training/pack.yaml")
	if err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(b.TempDir(), "large.log")
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	if _, err = f.WriteString("#Fields: date time c-ip cs-uri-stem cs(User-Agent)\n"); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 100000; i++ {
		if _, err = f.WriteString("2026-12-16 01:00:00 192.0.2.44 /resource TrainingClient/1.0\n"); err != nil {
			b.Fatal(err)
		}
	}
	if err = f.Close(); err != nil {
		b.Fatal(err)
	}
	start, end, _ := ParseWindow("2026-12-16T00:00:00Z", "2026-12-16T02:00:00Z")
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err = Process(path, pack, start, end, 100); err != nil {
			b.Fatal(err)
		}
	}
}
