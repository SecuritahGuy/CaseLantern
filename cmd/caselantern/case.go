package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/casework"
	"github.com/SecuritahGuy/caselantern/internal/replay"
	reportpkg "github.com/SecuritahGuy/caselantern/internal/report"
)

type assignments map[string]string

func (a *assignments) String() string { return "" }
func (a *assignments) Set(v string) error {
	key, path, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(key) == "" || strings.TrimSpace(path) == "" {
		return errors.New("invalid assignment")
	}
	if *a == nil {
		*a = assignments{}
	}
	if _, exists := (*a)[key]; exists {
		return errors.New("duplicate assignment")
	}
	(*a)[key] = path
	return nil
}

type caseRow struct {
	MappingID    string  `json:"mapping_id"`
	State        string  `json:"state"`
	AssetAlias   *string `json:"asset_alias"`
	Source       string  `json:"source"`
	Review       string  `json:"review"`
	PackID       string  `json:"pack_id,omitempty"`
	PackVersion  string  `json:"pack_version,omitempty"`
	PackSHA256   string  `json:"pack_sha256,omitempty"`
	InputSHA256  string  `json:"input_sha256,omitempty"`
	ReportSHA256 string  `json:"report_sha256,omitempty"`
	Coverage     string  `json:"coverage,omitempty"`
	Incident     string  `json:"incident,omitempty"`
	Matches      *int    `json:"matches,omitempty"`
	Hits         *int    `json:"hits,omitempty"`
	Retained     *int    `json:"retained,omitempty"`
	Omitted      *int    `json:"omitted,omitempty"`
	SharedInput  *bool   `json:"shared_input,omitempty"`
	JSON         string  `json:"report_json,omitempty"`
	HTML         string  `json:"report_html,omitempty"`
}
type caseSummary struct {
	Schema           string    `json:"schema"`
	CaseID           string    `json:"case_id"`
	ScopeSHA256      string    `json:"scope_sha256"`
	AdvisoryID       string    `json:"advisory_id"`
	AdvisoryRevision string    `json:"advisory_revision"`
	AdvisorySHA256   string    `json:"advisory_sha256"`
	Start            string    `json:"start"`
	End              string    `json:"end"`
	AnalysisTime     string    `json:"analysis_time"`
	Requested        int       `json:"requested"`
	Evaluated        int       `json:"evaluated"`
	Rows             []caseRow `json:"rows"`
}
type singleton struct {
	value   string
	set     bool
	invalid bool
}

func (s *singleton) String() string { return s.value }
func (s *singleton) Set(v string) error {
	if s.set || strings.TrimSpace(v) == "" {
		s.invalid = true
	}
	s.value = v
	s.set = true
	return nil
}
func number(v int) *int    { return &v }
func boolean(v bool) *bool { return &v }

func runCaseReplay(args []string) int {
	f := flag.NewFlagSet("case replay", flag.ContinueOnError)
	// flag errors may include operator-supplied paths; emit a fixed code instead.
	f.SetOutput(io.Discard)
	var scopeOpt, mapOpt, outOpt, clockOpt, capOpt singleton
	var packs, inputs assignments
	f.Var(&scopeOpt, "scope", "scope JSON")
	f.Var(&mapOpt, "advisory", "advisory map")
	f.Var(&outOpt, "out", "new output")
	f.Var(&clockOpt, "analysis-time", "analysis time")
	f.Var(&capOpt, "max-records", "per-source cap")
	f.Var(&packs, "pack", "mapping=pack")
	f.Var(&inputs, "input", "mapping=input")
	if f.Parse(args) != nil || f.NArg() != 0 || scopeOpt.invalid || mapOpt.invalid || outOpt.invalid || clockOpt.invalid || capOpt.invalid || !scopeOpt.set || !mapOpt.set || !outOpt.set || len(packs) == 0 || len(packs) != len(inputs) {
		fmt.Fprintln(os.Stderr, "case_usage_error")
		return 2
	}
	capN := 10000
	if capOpt.set {
		var err error
		capN, err = strconv.Atoi(capOpt.value)
		if err != nil || capN < 0 || capN > 10000 {
			fmt.Fprintln(os.Stderr, "case_usage_error")
			return 2
		}
	}
	now := time.Now().UTC()
	if clockOpt.set {
		var err error
		now, err = time.Parse(time.RFC3339Nano, clockOpt.value)
		if err != nil || !casework.HasZone(clockOpt.value) {
			fmt.Fprintln(os.Stderr, "case_usage_error")
			return 2
		}
		now = now.UTC()
	}
	scope, err := casework.LoadScope(scopeOpt.value)
	if err != nil {
		if errors.Is(err, casework.ErrIO) {
			fmt.Fprintln(os.Stderr, "scope_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "scope_rejected")
		return 2
	}
	mapping, err := advisory.LoadMap(mapOpt.value)
	if err != nil {
		if advisory.IsFileError(err) {
			fmt.Fprintln(os.Stderr, "advisory_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "advisory_rejected")
		return 2
	}
	if scope.AdvisorySHA256 != mapping.SHA256 {
		fmt.Fprintln(os.Stderr, "scope_advisory_mismatch")
		return 2
	}
	requested := map[string]casework.Target{}
	known := map[string]bool{}
	for _, m := range mapping.Mappings {
		known[m.ID] = true
	}
	for _, target := range scope.Targets {
		if !known[target.MappingID] {
			fmt.Fprintln(os.Stderr, "scope_target_rejected")
			return 2
		}
		requested[target.MappingID] = target
	}
	// Reject malformed assignments before examining any packs, independently of argument order.
	for key := range packs {
		if _, ok := requested[key]; !ok || inputs[key] == "" {
			fmt.Fprintln(os.Stderr, "case_assignment_rejected")
			return 2
		}
	}
	for key := range inputs {
		if _, ok := requested[key]; !ok || packs[key] == "" {
			fmt.Fprintln(os.Stderr, "case_assignment_rejected")
			return 2
		}
	}
	// Packs are loaded and bound in advisory map order before any evidence is opened.
	selected := map[string]advisory.Pack{}
	for _, entry := range mapping.Mappings {
		key := entry.ID
		path, supplied := packs[key]
		if !supplied {
			continue
		}
		pack, err := advisory.Load(path)
		if err != nil {
			if advisory.IsFileError(err) {
				fmt.Fprintln(os.Stderr, "pack_io_error")
				return 3
			}
			fmt.Fprintln(os.Stderr, "pack_rejected")
			return 2
		}
		binding, err := mapping.Bind(pack)
		if err != nil || binding.MappingID != key {
			fmt.Fprintln(os.Stderr, "advisory_binding_rejected")
			return 2
		}
		selected[key] = pack
	}
	if err = prepareOutput(outOpt.value); err != nil {
		fmt.Fprintln(os.Stderr, "output_conflict_or_io_error")
		return 3
	}
	created, err := os.Lstat(outOpt.value)
	if err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	success := false
	defer func() {
		if !success {
			current, e := os.Lstat(outOpt.value)
			if e == nil && os.SameFile(created, current) {
				_ = os.RemoveAll(outOpt.value)
			}
		}
	}()
	summary := caseSummary{Schema: "case-summary/v1alpha1", CaseID: scope.CaseID, ScopeSHA256: scope.SHA256, AdvisoryID: mapping.AdvisoryID, AdvisoryRevision: mapping.Revision, AdvisorySHA256: mapping.SHA256, Start: scope.Start, End: scope.End, AnalysisTime: casework.UTC(now), Requested: len(requested), Rows: []caseRow{}}
	for i, m := range mapping.Mappings {
		row := caseRow{MappingID: m.ID, Source: m.Source, Review: m.Review, State: "out_of_scope"}
		target, wanted := requested[m.ID]
		if wanted {
			row.State = "not_supplied"
			row.AssetAlias = target.AssetAlias
		}
		pack, supplied := selected[m.ID]
		if supplied {
			result, err := replay.Process(inputs[m.ID], pack, scope.StartTime, scope.EndTime, capN)
			if err != nil {
				var pathErr *os.PathError
				if errors.As(err, &pathErr) {
					fmt.Fprintln(os.Stderr, "input_io_error")
					return 3
				}
				fmt.Fprintln(os.Stderr, "input_rejected")
				return 2
			}
			report := replay.BuildReport(result, pack, scope.StartTime, scope.EndTime, now)
			binding, _ := mapping.Bind(pack)
			applyBinding(&report, &binding)
			dir := fmt.Sprintf("source-%03d", i+1)
			path := filepath.Join(outOpt.value, dir)
			if err = os.Mkdir(path, 0700); err != nil {
				fmt.Fprintln(os.Stderr, "output_io_error")
				return 3
			}
			if err = reportpkg.Write(path, report); err != nil {
				fmt.Fprintln(os.Stderr, "output_io_error")
				return 3
			}
			raw, err := os.ReadFile(filepath.Join(path, "report.json"))
			if err != nil {
				fmt.Fprintln(os.Stderr, "output_io_error")
				return 3
			}
			row.State = "evaluated"
			row.PackID = pack.Definition.ID
			row.PackVersion = pack.Definition.Version
			row.PackSHA256 = pack.SHA256
			row.InputSHA256 = result.Digest
			row.ReportSHA256 = casework.Digest(raw)
			row.Coverage = report.Coverage
			row.Incident = report.Incident
			row.Matches = number(result.TotalMatches)
			row.Hits = number(result.TotalHits)
			row.Retained = number(len(result.Records))
			row.Omitted = number(result.TotalMatches - len(result.Records))
			row.SharedInput = boolean(false)
			row.JSON = dir + "/report.json"
			row.HTML = dir + "/report.html"
			summary.Evaluated++
		}
		summary.Rows = append(summary.Rows, row)
	}
	seen := map[string]int{}
	for _, r := range summary.Rows {
		if r.State == "evaluated" {
			seen[r.InputSHA256]++
		}
	}
	for i := range summary.Rows {
		row := &summary.Rows[i]
		if row.State == "evaluated" {
			row.SharedInput = boolean(seen[row.InputSHA256] > 1)
		}
	}
	body, err := casework.Encode(summary)
	if err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	var html bytes.Buffer
	if err = casePage.Execute(&html, summary); err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	if err = writeCaseFile(filepath.Join(outOpt.value, "case.json"), body); err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	if err = writeCaseFile(filepath.Join(outOpt.value, "case.html"), html.Bytes()); err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	success = true
	fmt.Printf("Case ready: %d requested; %d evaluated\n", summary.Requested, summary.Evaluated)
	return 0
}

var casePage = template.Must(template.New("case").Funcs(template.FuncMap{"shared": func(value *bool) bool { return value != nil && *value }}).Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Case evidence</title><style>body{font:16px system-ui;max-width:1100px;margin:auto;padding:1rem}table{border-collapse:collapse;width:100%}th,td{border:1px solid #777;padding:.5rem;text-align:left}tr.evaluated{background:#e7f4e9}tr.not_supplied{background:#fff1ce}tr.out_of_scope{background:#ececec}</style></head><body><h1>Case {{.CaseID}}</h1><p>Advisory {{.AdvisoryID}} revision {{.AdvisoryRevision}} · map SHA-256 {{.AdvisorySHA256}} · scope SHA-256 {{.ScopeSHA256}}</p><p>Window {{.Start}} through {{.End}} · analyzed {{.AnalysisTime}}. Requested {{.Requested}}, evaluated {{.Evaluated}}. Asset aliases are operator claims. Shared input bytes do not establish independent corroboration or authenticity.</p><table><caption>Evidence sources and independent results</caption><thead><tr><th scope="col">Mapping</th><th scope="col">Asset alias</th><th scope="col">State</th><th scope="col">Pack</th><th scope="col">Coverage</th><th scope="col">Matches and retention</th><th scope="col">Incident</th><th scope="col">Evidence identity</th><th scope="col">Reports</th></tr></thead><tbody>{{range .Rows}}<tr class="{{.State}}"><th scope="row">{{.MappingID}}</th><td>{{if .AssetAlias}}{{.AssetAlias}}{{else}}unknown{{end}}</td><td>{{.State}}</td>{{if eq .State "evaluated"}}<td>{{.PackID}} {{.PackVersion}}</td><td>{{.Coverage}}{{if eq .Coverage "unavailable"}} (evidence unavailable){{end}}</td><td>{{.Matches}} matching records; {{.Retained}} retained; {{.Omitted}} omitted; {{.Hits}} check hits{{if eq .Coverage "unavailable"}} (not evidence of no activity){{end}}</td><td>{{.Incident}}</td><td>{{if shared .SharedInput}}Shared input SHA-256: {{.InputSHA256}}{{else}}Input SHA-256: {{.InputSHA256}}{{end}}</td><td><a href="{{.HTML}}">HTML</a> <a href="{{.JSON}}">JSON</a></td>{{else}}<td colspan="6">{{if eq .State "not_supplied"}}Requested evidence not supplied; no result.{{else}}Outside requested scope; no result.{{end}}</td>{{end}}</tr>{{end}}</tbody></table></body></html>`))

// writeCaseFile allows output failures to be exercised without relying on filesystem-specific behavior.
var writeCaseFile = writeExclusive
