package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/change"
	"github.com/SecuritahGuy/caselantern/internal/content"
	"github.com/SecuritahGuy/caselantern/internal/replay"
	"github.com/SecuritahGuy/caselantern/internal/report"
	appversion "github.com/SecuritahGuy/caselantern/internal/version"
)

var version = appversion.Current

func main()                 { os.Exit(run(os.Args[1:])) }
func run(args []string) int { return runAt(args, time.Now().UTC()) }
func runAt(args []string, now time.Time) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Printf("caselantern %s\nUsage: caselantern version | scan node --pack FILE --node ABSOLUTE-FILE --out DIR | validate --pack FILE [--advisory FILE] | replay --pack FILE [--advisory FILE] --input FILE --start RFC3339 --end RFC3339 --out DIR | case replay --scope FILE --advisory FILE --pack ID=FILE --input ID=FILE --out DIR | import --input FILE --out DIR | plan --input FILE --out FILE | receipt --plan FILE --input FILE --out DIR | verify --plan FILE --receipt FILE --observation FILE --out DIR | content verify --bundle FILE --trust FILE [--now RFC3339]\n", version)
		return 0
	}
	switch args[0] {
	case "version":
		fmt.Println("caselantern", version)
		return 0
	case "import":
		return runImport(args[1:])
	case "validate":
		return runValidate(args[1:])
	case "replay":
		return runReplay(args[1:])
	case "plan":
		return runPlan(args[1:])
	case "receipt":
		return runReceipt(args[1:], now)
	case "verify":
		return runVerify(args[1:], now)
	case "scan":
		if len(args) < 2 || args[1] != "node" {
			fmt.Fprintln(os.Stderr, "scan_usage_error")
			return 2
		}
		return runNodeScan(args[2:])
	case "case":
		if len(args) < 2 || args[1] != "replay" {
			fmt.Fprintln(os.Stderr, "case_usage_error")
			return 2
		}
		return runCaseReplay(args[2:])
	case "content":
		if len(args) < 2 || args[1] != "verify" {
			fmt.Fprintln(os.Stderr, "usage: content verify --bundle FILE --trust FILE [--now RFC3339]")
			return 2
		}
		return runContentVerify(args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: caselantern version | scan | validate | replay | case replay | import | plan | receipt | verify")
		return 2
	}
}

func runContentVerify(args []string) int {
	f := flag.NewFlagSet("content verify", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	bundle := f.String("bundle", "", "signed content zip bundle")
	trust := f.String("trust", "", "operator-controlled offline trust policy JSON")
	nowText := f.String("now", "", "explicit RFC3339 verification clock (defaults to current UTC)")
	if f.Parse(args) != nil || *bundle == "" || *trust == "" || f.NArg() != 0 {
		return 2
	}
	now := time.Now().UTC()
	if *nowText != "" {
		parsed, err := time.Parse(time.RFC3339, *nowText)
		if err != nil || !hasZone(*nowText) {
			fmt.Fprintln(os.Stderr, "invalid_content_time")
			return 2
		}
		now = parsed.UTC()
	}
	r, err := content.Verify(*bundle, *trust, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "content_bundle_rejected")
		return 2
	}
	basis := "system clock"
	if *nowText != "" {
		basis = "explicit clock"
	}
	fmt.Printf("Verified signed content %s@%s with key %s; files %d; manifest sha256 %s; bundle sha256 %s; evaluated at %s (%s)\n", r.Manifest.ID, r.Manifest.Version, r.KeyID, r.Files, r.ManifestSHA256, r.BundleSHA256, r.EvaluatedAt, basis)
	return 0
}

func runPlan(args []string) int {
	f := flag.NewFlagSet("plan", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	input := f.String("input", "", "change-plan-request/v1alpha1 JSON")
	out := f.String("out", "", "new plan JSON file")
	created := f.String("created-at", "", "explicit RFC3339 plan clock (defaults to current UTC)")
	if f.Parse(args) != nil || *input == "" || *out == "" || f.NArg() != 0 {
		return 2
	}
	r, _, err := change.LoadRequest(*input)
	if err != nil {
		if errors.Is(err, change.ErrIO) {
			fmt.Fprintln(os.Stderr, "plan_input_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "plan_rejected")
		return 2
	}
	now := time.Now().UTC()
	if *created != "" {
		now, err = time.Parse(time.RFC3339Nano, *created)
		if err != nil || !hasZone(*created) {
			fmt.Fprintln(os.Stderr, "invalid_plan_time")
			return 2
		}
		now = now.UTC()
	}
	p, err := change.CreatePlan(r, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "plan_rejected")
		return 2
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "plan_encode_error")
		return 3
	}
	if err = writeExclusive(*out, append(b, '\n')); err != nil {
		fmt.Fprintln(os.Stderr, "plan_output_conflict_or_io_error")
		return 3
	}
	state := "blocked"
	if p.Actionable {
		state = "ready_for_owner_review"
	}
	fmt.Printf("Plan %s: %s; blockers %d\n", p.PlanID, state, len(p.Blockers))
	return 0
}

func runReceipt(args []string, now time.Time) int {
	f := flag.NewFlagSet("receipt", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	planPath := f.String("plan", "", "plan JSON file")
	input := f.String("input", "", "external receipt JSON file")
	assessment := f.String("assessment", "", "optional source assessment to retain investigation findings")
	out := f.String("out", "", "new report directory")
	if f.Parse(args) != nil || *planPath == "" || *input == "" || *out == "" || f.NArg() != 0 {
		return 2
	}
	p, pb, err := change.LoadPlan(*planPath)
	if err != nil {
		return changeInputExit("plan", err)
	}
	r, rb, err := change.LoadReceipt(*input)
	if err != nil {
		return changeInputExit("receipt", err)
	}
	base, err := optionalAssessment(*assessment, p.Request.EvidenceSHA256)
	if err != nil {
		return changeInputExit("assessment", err)
	}
	var obs *change.Observation
	var ob []byte
	result := change.Evaluate(p, pb, r, rb, obs, ob, now)
	return writeWorkflowReport(result, base, change.Hash(rb), *out, "change_receipt", "change-receipt/v1alpha1")
}

func runVerify(args []string, now time.Time) int {
	f := flag.NewFlagSet("verify", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	planPath := f.String("plan", "", "plan JSON file")
	receiptPath := f.String("receipt", "", "external receipt JSON file")
	observationPath := f.String("observation", "", "fresh target observation JSON file")
	assessment := f.String("assessment", "", "optional source assessment to retain investigation findings")
	out := f.String("out", "", "new report directory")
	if f.Parse(args) != nil || *planPath == "" || *receiptPath == "" || *observationPath == "" || *out == "" || f.NArg() != 0 {
		return 2
	}
	p, pb, err := change.LoadPlan(*planPath)
	if err != nil {
		return changeInputExit("plan", err)
	}
	r, rb, err := change.LoadReceipt(*receiptPath)
	if err != nil {
		return changeInputExit("receipt", err)
	}
	o, ob, err := change.LoadObservation(*observationPath)
	if err != nil {
		return changeInputExit("observation", err)
	}
	base, err := optionalAssessment(*assessment, p.Request.EvidenceSHA256)
	if err != nil {
		return changeInputExit("assessment", err)
	}
	result := change.Evaluate(p, pb, r, rb, &o, ob, now)
	return writeWorkflowReport(result, base, change.Hash(ob), *out, "change_verification", "verification-observation/v1alpha1")
}

func changeInputExit(kind string, err error) int {
	if errors.Is(err, change.ErrIO) {
		fmt.Fprintln(os.Stderr, kind+"_io_error")
		return 3
	}
	fmt.Fprintln(os.Stderr, kind+"_rejected")
	return 2
}

func optionalAssessment(path, expectedDigest string) (*report.Report, error) {
	if path == "" {
		return nil, nil
	}
	r, err := report.Import(path)
	if err != nil {
		return nil, err
	}
	if r.InputSHA256 != expectedDigest {
		return nil, errors.New("assessment digest mismatch")
	}
	return &r, nil
}

func writeWorkflowReport(result change.Result, base *report.Report, inputHash, out, sourceKind, sourceSchema string) int {
	if err := prepareOutput(out); err != nil {
		fmt.Fprintln(os.Stderr, "output_conflict_or_io_error")
		return 3
	}
	created, err := os.Lstat(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	r := report.Report{Schema: "advisory-report/v1alpha1", EngineVersion: version, SourceKind: sourceKind, SourceSchema: sourceSchema, InputSHA256: inputHash, Coverage: "unavailable", Incident: "undetermined", Findings: []report.Finding{}, Sources: []report.CoverageSource{}, Catalog: map[string]string{}, Applicability: "unknown", Change: "unknown", Restart: "unknown", Verification: "unknown"}
	if base != nil {
		r = *base
		r.Findings = append([]report.Finding{}, base.Findings...)
		r.Sources = append([]report.CoverageSource{}, base.Sources...)
	} else {
		r.Limitations = append(r.Limitations, "prior_findings_not_supplied")
	}
	r.ChangePlan = &result.Plan
	r.ChangeReceipt = &result.Receipt
	r.VerificationDetails = &result.Verification
	r.Verification = result.Verification.Status
	r.Sources = append(r.Sources, report.CoverageSource{Source: "change_management", Status: "read_as_reported", ReasonCodes: nonemptyCode(result.Receipt.ReasonCode), Counts: map[string]int{"items": len(result.Receipt.Items)}})
	if err = report.Write(out, r); err != nil {
		removeCreatedEmptyDirectory(out, created)
		fmt.Fprintln(os.Stderr, "output_write_error")
		return 3
	}
	fmt.Printf("Change report ready: receipt %s; verification %s; incident %s\n", result.Receipt.Status, result.Verification.Status, r.Incident)
	return 0
}

func nonemptyCode(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func writeExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	info, _ := f.Stat()
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		now, e := os.Lstat(path)
		if e == nil && info != nil && os.SameFile(info, now) {
			_ = os.Remove(path)
		}
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	return nil
}

type optionalAdvisory struct {
	path    string
	present bool
	invalid bool
}

func (a *optionalAdvisory) String() string { return a.path }

func (a *optionalAdvisory) Set(value string) error {
	if a.present || strings.TrimSpace(value) == "" {
		a.invalid = true
	}
	a.path, a.present = value, true
	return nil
}

func bindAdvisory(option optionalAdvisory, pack advisory.Pack) (*advisory.Binding, int) {
	if !option.present {
		return nil, 0
	}
	doc, err := advisory.LoadMap(option.path)
	if err != nil {
		if advisory.IsFileError(err) {
			fmt.Fprintln(os.Stderr, "advisory_io_error")
			return nil, 3
		}
		fmt.Fprintln(os.Stderr, "advisory_rejected")
		return nil, 2
	}
	binding, err := doc.Bind(pack)
	if err != nil {
		fmt.Fprintln(os.Stderr, "advisory_binding_rejected")
		return nil, 2
	}
	return &binding, 0
}

func runValidate(args []string) int {
	f := flag.NewFlagSet("validate", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	packPath := f.String("pack", "", "advisory definition YAML")
	var mapOption optionalAdvisory
	f.Var(&mapOption, "advisory", "optional advisory map YAML")
	if f.Parse(args) != nil || mapOption.invalid || *packPath == "" || f.NArg() != 0 {
		return 2
	}
	pack, versionPack, err := advisory.LoadForValidation(*packPath)
	if err != nil {
		if advisory.IsFileError(err) {
			fmt.Fprintln(os.Stderr, "pack_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "pack_rejected")
		return 2
	}
	if versionPack != nil {
		if mapOption.present {
			fmt.Fprintln(os.Stderr, "pack_rejected")
			return 2
		}
		fmt.Printf("Valid version advisory: %s %s (%d ranges)\n", versionPack.ID, versionPack.Version, len(versionPack.Ranges))
		return 0
	}

	binding, code := bindAdvisory(mapOption, pack)
	if code != 0 {
		return code
	}
	if binding != nil {
		fmt.Printf("Valid advisory %s revision %s, mapping %s, pack %s %s (%d checks); selected mapping only\n", binding.AdvisoryID, binding.Revision, binding.MappingID, pack.Definition.ID, pack.Definition.Version, len(pack.Definition.Checks))
	} else {
		fmt.Printf("Valid advisory pack: %s %s (%d checks)\n", pack.Definition.ID, pack.Definition.Version, len(pack.Definition.Checks))
	}
	return 0
}
func runReplay(args []string) int {
	f := flag.NewFlagSet("replay", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	packPath := f.String("pack", "", "advisory definition YAML")
	var mapOption optionalAdvisory
	f.Var(&mapOption, "advisory", "optional advisory map YAML")
	input := f.String("input", "", "log file supported by the selected pack")
	startArg := f.String("start", "", "inclusive RFC3339 lower bound")
	endArg := f.String("end", "", "inclusive RFC3339 upper bound")
	out := f.String("out", "", "new output directory")
	analysisArg := f.String("analysis-time", "", "RFC3339 analysis clock (defaults to current UTC)")
	capRecords := f.Int("max-records", 10000, "maximum retained match records")
	if f.Parse(args) != nil || mapOption.invalid || *packPath == "" || *input == "" || *startArg == "" || *endArg == "" || *out == "" || f.NArg() != 0 || *capRecords < 0 {
		return 2
	}
	pack, err := advisory.Load(*packPath)
	if err != nil {
		if advisory.IsFileError(err) {
			fmt.Fprintln(os.Stderr, "pack_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "pack_rejected")
		return 2
	}
	binding, code := bindAdvisory(mapOption, pack)
	if code != 0 {
		return code
	}
	start, end, err := replay.ParseWindow(*startArg, *endArg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid_window")
		return 2
	}
	analyzed := time.Now().UTC()
	if *analysisArg != "" {
		analyzed, err = time.Parse(time.RFC3339Nano, *analysisArg)
		if err != nil || !hasZone(*analysisArg) {
			fmt.Fprintln(os.Stderr, "invalid_analysis_time")
			return 2
		}
		analyzed = analyzed.UTC()
	}
	result, err := replay.Process(*input, pack, start, end, *capRecords)
	if err != nil {
		if _, ok := err.(*os.PathError); ok {
			fmt.Fprintln(os.Stderr, "input_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "input_rejected")
		return 2
	}
	if err = prepareOutput(*out); err != nil {
		fmt.Fprintln(os.Stderr, "output_conflict_or_io_error")
		return 3
	}
	created, err := os.Lstat(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	r := replay.BuildReport(result, pack, start, end, analyzed)
	applyBinding(&r, binding)
	if err = report.Write(*out, r); err != nil {
		removeCreatedEmptyDirectory(*out, created)
		fmt.Fprintln(os.Stderr, "output_write_error")
		return 3
	}
	fmt.Printf("Replay ready: %d match records; %d check hits; coverage %s; incident %s\n", result.TotalMatches, result.TotalHits, r.Coverage, r.Incident)
	return 0
}
func applyBinding(r *report.Report, binding *advisory.Binding) {
	if binding == nil {
		return
	}
	r.Catalog["advisory_id"] = binding.AdvisoryID
	r.Catalog["advisory_revision"] = binding.Revision
	r.Catalog["advisory_sha256"] = binding.SHA256
	r.Catalog["mapping_id"] = binding.MappingID
}
func hasZone(s string) bool { return strings.HasSuffix(s, "Z") || strings.LastIndexAny(s, "+-") > 9 }
func prepareOutput(path string) error {
	clean := filepath.Clean(path)
	if path == "" || clean == "." || containsParentTraversal(clean) {
		return fmt.Errorf("invalid output")
	}
	return os.Mkdir(path, 0700)
}
func containsParentTraversal(path string) bool {
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if part == ".." {
			return true
		}
	}
	return false
}
func runImport(args []string) int {
	f := flag.NewFlagSet("import", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	input := f.String("input", "", "regular JSON input")
	out := f.String("out", "", "fresh output directory")
	if f.Parse(args) != nil || *input == "" || *out == "" || f.NArg() != 0 {
		return 2
	}
	st, err := os.Lstat(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "input_io_error")
		return 3
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		fmt.Fprintln(os.Stderr, "input_not_regular")
		return 2
	}
	r, err := report.Import(*input)
	if err != nil {
		if report.IsInputIOError(err) {
			fmt.Fprintln(os.Stderr, "input_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "import_rejected:", safeError(err))
		return 2
	}
	if err = prepareOutput(*out); err != nil {
		fmt.Fprintln(os.Stderr, "output_conflict_or_io_error")
		return 3
	}
	outputInfo, err := os.Lstat(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	if err = report.Write(*out, r); err != nil {
		removeCreatedEmptyDirectory(*out, outputInfo)
		fmt.Fprintln(os.Stderr, "output_write_error")
		return 3
	}
	fmt.Printf("Report ready: %d unique records; coverage %s; incident %s\n", r.UniqueRecords, r.Coverage, r.Incident)
	return 0
}
func safeError(err error) string { return report.SafeImportError(err) }
func removeCreatedEmptyDirectory(path string, created os.FileInfo) {
	if created == nil || !created.IsDir() {
		return
	}
	current, err := os.Lstat(path)
	if err == nil && os.SameFile(created, current) {
		_ = os.Remove(path)
	}
}
