package replay

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/report"
	appversion "github.com/SecuritahGuy/caselantern/internal/version"
)

const (
	MaxLogBytes  = int64(4 << 30)
	MaxLineBytes = 1 << 20
)

var ErrLog = errors.New("invalid or unsupported W3C log")

type Record struct {
	Line   int
	Time   time.Time
	Checks []string
}

type Matcher struct {
	byIP map[netip.Addr][]orderedCheck
	byUA map[string][]orderedCheck
}

type orderedCheck struct {
	id    string
	order int
}

func NewMatcher(pack advisory.Pack) Matcher {
	m := Matcher{byIP: make(map[netip.Addr][]orderedCheck), byUA: make(map[string][]orderedCheck)}
	for i, check := range pack.Definition.Checks {
		entry := orderedCheck{id: check.ID, order: i}
		switch check.Field {
		case "client.ip":
			m.byIP[check.IP] = append(m.byIP[check.IP], entry)
		case "user_agent":
			m.byUA[check.Value] = append(m.byUA[check.Value], entry)
		}
	}
	return m
}

func (m Matcher) Match(ip netip.Addr, userAgent string) []string {
	hits := make([]orderedCheck, 0, len(m.byIP[ip])+len(m.byUA[userAgent]))
	if ip.IsValid() {
		hits = append(hits, m.byIP[ip]...)
	}
	if userAgent != "" {
		hits = append(hits, m.byUA[userAgent]...)
	}
	if len(hits) > 1 {
		sort.Slice(hits, func(i, j int) bool { return hits[i].order < hits[j].order })
	}
	ids := make([]string, len(hits))
	for i, hit := range hits {
		ids[i] = hit.id
	}
	return ids
}

type Result struct {
	Format        string
	Digest        string
	Records       []Record
	TotalMatches  int
	TotalHits     int
	InWindow      int
	Outside       int
	Malformed     int
	InvalidTime   int
	InvalidLayout int
	IPPresent     int
	UAPresent     int
	HeaderMissing int
	CheckHits     map[string]int
	Counters      map[string]int
}

func Process(path string, pack advisory.Pack, start, end time.Time, capRecords int) (Result, error) {
	if !advisory.SupportedProvider(pack.Definition.Source, pack.Definition.Review) {
		return Result{}, ErrLog
	}
	switch pack.Definition.Source {
	case "iis.w3c":
		return processW3C(path, pack, start, end, capRecords)
	case "nginx.jsonl":
		return processNGINX(path, pack, start, end, capRecords)
	default:
		return Result{}, ErrLog
	}
}

func processW3C(path string, pack advisory.Pack, start, end time.Time, capRecords int) (Result, error) {
	if start.After(end) || capRecords < 0 {
		return Result{}, ErrLog
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Result{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Result{}, ErrLog
	}
	f, err := os.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return Result{}, err
	}
	if !os.SameFile(info, opened) {
		return Result{}, ErrLog
	}
	hash := sha256.New()
	input := &limitedHashReader{r: io.TeeReader(f, hash), remaining: MaxLogBytes + 1}
	br := bufio.NewReaderSize(input, 64<<10)
	res := Result{Format: "iis.w3c", Records: []Record{}, CheckHits: map[string]int{}, Counters: map[string]int{}}
	matcher := NewMatcher(pack)
	fields := map[string]int(nil)
	lineNo, bytesRead := 0, int64(0)
	for {
		line, tooLong, n, readErr := readLine(br, MaxLineBytes)
		bytesRead += int64(n)
		if bytesRead > MaxLogBytes {
			return Result{}, ErrLog
		}
		if readErr != nil && readErr != io.EOF {
			return Result{}, readErr
		}
		if n == 0 && readErr == io.EOF {
			break
		}
		lineNo++
		if tooLong {
			res.Malformed++
			fields = nil // An oversized line may have been a header; never reuse an old mapping.
			if readErr == io.EOF {
				break
			}
			continue
		}
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if !utf8.ValidString(trimmed) {
			res.Malformed++
			if strings.HasPrefix(trimmed, "#Fields:") {
				fields = nil
				res.HeaderMissing++
			}
			if readErr == io.EOF {
				break
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#Fields:") {
			fields = nil
			names, ok := tokenize(strings.TrimSpace(strings.TrimPrefix(trimmed, "#Fields:")))
			if ok && len(names) > 0 {
				m := make(map[string]int, len(names))
				valid := true
				for i, name := range names {
					key := strings.ToLower(name)
					if _, exists := m[key]; exists {
						valid = false
						break
					}
					m[key] = i
				}
				if valid {
					if _, d := m["date"]; d {
						if _, t := m["time"]; t {
							fields = m
						}
					}
				}
			}
			if fields == nil {
				res.HeaderMissing++
			}
			if readErr == io.EOF {
				break
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if readErr == io.EOF {
				break
			}
			continue
		}
		if fields == nil {
			res.HeaderMissing++
			if readErr == io.EOF {
				break
			}
			continue
		}
		cols, ok := tokenize(trimmed)
		if !ok || len(cols) != len(fields) {
			res.InvalidLayout++
			if readErr == io.EOF {
				break
			}
			continue
		}
		date, timePart := cols[fields["date"]], cols[fields["time"]]
		tm, e := time.Parse("2006-01-02 15:04:05", date+" "+timePart)
		if e != nil {
			res.InvalidTime++
			if readErr == io.EOF {
				break
			}
			continue
		}
		if tm.Before(start) || tm.After(end) {
			res.Outside++
			if readErr == io.EOF {
				break
			}
			continue
		}
		res.InWindow++
		ipText, ua := "", ""
		if i, ok := fields["c-ip"]; ok && cols[i] != "-" {
			ipText = cols[i]
		}
		if i, ok := fields["cs(user-agent)"]; ok && cols[i] != "-" {
			ua = cols[i]
		}
		var ip netip.Addr
		if ipText != "" {
			if parsed, e := netip.ParseAddr(ipText); e == nil {
				ip = parsed.Unmap()
				res.IPPresent++
			}
		}
		if ua != "" {
			res.UAPresent++
		}
		checks := matcher.Match(ip, ua)
		if len(checks) > 0 {
			res.TotalMatches++
			res.TotalHits += len(checks)
			for _, id := range checks {
				res.CheckHits[id]++
			}
			if len(res.Records) < capRecords {
				res.Records = append(res.Records, Record{Line: lineNo, Time: tm.UTC(), Checks: checks})
			}
		}
		if readErr == io.EOF {
			break
		}
	}
	if bytesRead > MaxLogBytes {
		return Result{}, ErrLog
	}
	// Ensure the digest includes every byte even when row processing stopped on an EOF edge.
	if _, err := io.Copy(io.Discard, input); err != nil {
		return Result{}, err
	}
	if input.exceeded {
		return Result{}, ErrLog
	}
	res.Digest = hex.EncodeToString(hash.Sum(nil))
	return res, nil
}

type limitedHashReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (r *limitedHashReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		var b [1]byte
		n, e := r.r.Read(b[:])
		if n > 0 {
			r.exceeded = true
		}
		return 0, e
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, e := r.r.Read(p)
	r.remaining -= int64(n)
	return n, e
}

func readLine(r *bufio.Reader, limit int) (string, bool, int, error) {
	var b []byte
	total := 0
	var last byte
	for {
		part, err := r.ReadSlice('\n')
		total += len(part)
		if len(part) > 0 {
			last = part[len(part)-1]
		}
		if len(b)+len(part) <= limit+1 {
			b = append(b, part...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && err != io.EOF {
			return "", false, total, err
		}
		lineBytes := total
		if last == '\n' {
			lineBytes--
		}
		if lineBytes > limit {
			return "", true, total, err
		}
		return strings.TrimSuffix(string(b), "\n"), false, total, err
	}
}

func tokenize(s string) ([]string, bool) {
	out := make([]string, 0, 16)
	var b strings.Builder
	quoted, active := false, false
	for _, r := range s {
		if r == '"' {
			quoted = !quoted
			active = true
			continue
		}
		if (r == ' ' || r == '\t') && !quoted {
			if active {
				out = append(out, b.String())
				b.Reset()
				active = false
			}
			continue
		}
		b.WriteRune(r)
		active = true
	}
	if quoted {
		return nil, false
	}
	if active {
		out = append(out, b.String())
	}
	return out, true
}

func ParseWindow(startArg, endArg string) (time.Time, time.Time, error) {
	start, e := time.Parse(time.RFC3339Nano, startArg)
	if e != nil || !hasZone(startArg) {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid window")
	}
	end, e := time.Parse(time.RFC3339Nano, endArg)
	if e != nil || !hasZone(endArg) || end.Before(start) {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid window")
	}
	return start.UTC(), end.UTC(), nil
}
func hasZone(s string) bool {
	if strings.HasSuffix(s, "Z") || strings.HasSuffix(s, "z") {
		return true
	}
	i := strings.LastIndexAny(s, "+-")
	return i > 9
}

func BuildReport(result Result, pack advisory.Pack, start, end, analyzed time.Time) report.Report {
	sourceName := "iis_w3c"
	sourceKind := "w3c_replay"
	findingFamily := "iis_w3c"
	review := pack.Definition.Review
	if result.Format == "nginx.jsonl" {
		sourceName = "nginx_jsonl"
		sourceKind = "nginx_jsonl_replay"
		findingFamily = "nginx_jsonl"
	}
	coverage := "read_as_reported"
	reasons := []string{}
	if result.InWindow == 0 {
		coverage = "unavailable"
		reasons = append(reasons, "no_in_window_rows")
	}
	if result.Outside > 0 || result.Malformed > 0 || result.InvalidLayout > 0 || result.InvalidTime > 0 || result.HeaderMissing > 0 || result.IPPresent < result.InWindow || result.UAPresent < result.InWindow {
		if coverage != "unavailable" {
			coverage = "partial"
		}
		reasons = append(reasons, "coverage_incomplete")
	}
	if result.Malformed > 0 {
		reasons = append(reasons, "malformed_rows")
	}
	if result.InvalidLayout > 0 {
		reasons = append(reasons, "invalid_layout")
	}
	if result.InvalidTime > 0 {
		reasons = append(reasons, "invalid_timestamps")
	}
	if result.Outside > 0 {
		reasons = append(reasons, "rows_outside_window")
	}
	if result.IPPresent < result.InWindow {
		reasons = append(reasons, "client_ip_incomplete")
	}
	if result.UAPresent < result.InWindow {
		reasons = append(reasons, "user_agent_incomplete")
	}
	sort.Strings(reasons)
	incident := "undetermined"
	if result.TotalHits > 0 {
		incident = "review_required"
	}
	findingList := make([]report.Finding, 0, len(result.Records))
	for i, rec := range result.Records {
		line := rec.Line
		findingList = append(findingList, report.Finding{ID: fmt.Sprintf("finding-%06d", i+1), Family: findingFamily, Kind: "advisory_match", Line: &line, EventTime: rec.Time.Format(time.RFC3339Nano), Indicators: append([]string(nil), rec.Checks...), IdentityStrength: "physical_line", References: []report.Reference{{Alias: fmt.Sprintf("line-%06d", line), Line: &line}}})
	}
	sourceCounts := map[string]int{"in_window_rows": result.InWindow, "outside_window_rows": result.Outside, "malformed_rows": result.Malformed, "invalid_layout_rows": result.InvalidLayout, "invalid_timestamps": result.InvalidTime, "total_match_records": result.TotalMatches, "retained_match_records": len(result.Records), "omitted_match_records": result.TotalMatches - len(result.Records), "total_check_hits": result.TotalHits}
	for key, value := range result.Counters {
		sourceCounts[key] = value
	}
	sources := []report.CoverageSource{{Source: sourceName, Status: coverage, ReasonCodes: reasons, Counts: sourceCounts}}
	metrics := []report.CoverageMetric{{Source: sourceName, Field: "client_ip", Numerator: result.IPPresent, Denominator: result.InWindow, Ratio: ratio(result.IPPresent, result.InWindow)}, {Source: sourceName, Field: "user_agent", Numerator: result.UAPresent, Denominator: result.InWindow, Ratio: ratio(result.UAPresent, result.InWindow)}}
	checkCoverage := make([]report.ReplayCheckCoverage, 0, len(pack.Definition.Checks))
	for _, check := range pack.Definition.Checks {
		assessable := result.UAPresent
		if check.Field == "client.ip" {
			assessable = result.IPPresent
		}
		hits := result.CheckHits[check.ID]
		metrics = append(metrics, report.CoverageMetric{Source: sourceName, Field: "assessable_" + check.ID, Numerator: assessable, Denominator: result.InWindow, Ratio: ratio(assessable, result.InWindow)})
		checkCoverage = append(checkCoverage, report.ReplayCheckCoverage{ID: check.ID, Field: check.Field, InWindow: result.InWindow, Assessable: assessable, Unavailable: result.InWindow - assessable, Hits: hits, Ratio: ratio(assessable, result.InWindow)})
		metrics = append(metrics, report.CoverageMetric{Source: sourceName, Field: "check_" + check.ID, Numerator: hits, Denominator: result.InWindow, Ratio: ratio(hits, result.InWindow)})
	}
	counters := map[string]int{"in_window_rows": result.InWindow, "outside_window_rows": result.Outside, "malformed_rows": result.Malformed, "invalid_layout_rows": result.InvalidLayout, "invalid_timestamps": result.InvalidTime, "ip_present": result.IPPresent, "user_agent_present": result.UAPresent}
	if result.Format == "iis.w3c" {
		counters["rows_without_fields_header"] = result.HeaderMissing
	}
	for key, value := range result.Counters {
		counters[key] = value
	}
	return report.Report{Schema: "advisory-replay-report/v1alpha1", EngineVersion: appversion.Current, SourceKind: sourceKind, InputSHA256: result.Digest, Coverage: coverage, Incident: incident, UniqueRecords: result.TotalMatches, Findings: findingList, Sources: sources, Metrics: metrics, Catalog: map[string]string{}, Applicability: "unknown", Change: "unknown", Restart: "unknown", Verification: "unknown", Replay: &report.ReplayMetadata{InputFormat: result.Format, Review: review, Checks: checkCoverage, PackID: pack.Definition.ID, PackVersion: pack.Definition.Version, PackSHA256: pack.SHA256, InputSHA256: result.Digest, StartUTC: start.UTC().Format(time.RFC3339Nano), EndUTC: end.UTC().Format(time.RFC3339Nano), AnalysisTimeUTC: analyzed.UTC().Format(time.RFC3339Nano), OriginalCollectionTime: "unknown", TotalMatchRecords: result.TotalMatches, RetainedMatchRecords: len(result.Records), OmittedMatchRecords: result.TotalMatches - len(result.Records), TotalCheckHits: result.TotalHits, RetainedCheckHits: retainedHits(result.Records), Counters: counters}}
}
func retainedHits(records []Record) int {
	n := 0
	for _, r := range records {
		n += len(r.Checks)
	}
	return n
}
func ratio(n, d int) string {
	if d == 0 {
		return "unavailable"
	}
	return fmt.Sprintf("%.4f", float64(n)/float64(d))
}
