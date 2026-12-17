package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/replay"
	"github.com/SecuritahGuy/caselantern/internal/report"
	appversion "github.com/SecuritahGuy/caselantern/internal/version"
)

var version = appversion.Current

func main() { os.Exit(run(os.Args[1:])) }
func run(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Printf("caselantern %s\nUsage: caselantern version | validate --pack FILE | replay --pack FILE --input FILE --start RFC3339 --end RFC3339 --out DIR | import --input FILE --out DIR\n", version)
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
	default:
		fmt.Fprintln(os.Stderr, "usage: caselantern version | validate | replay | import")
		return 2
	}
}
func runValidate(args []string) int {
	f := flag.NewFlagSet("validate", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	packPath := f.String("pack", "", "advisory definition YAML")
	if f.Parse(args) != nil || *packPath == "" || f.NArg() != 0 {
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
	fmt.Printf("Valid advisory pack: %s %s (%d checks)\n", pack.Definition.ID, pack.Definition.Version, len(pack.Definition.Checks))
	return 0
}
func runReplay(args []string) int {
	f := flag.NewFlagSet("replay", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	packPath := f.String("pack", "", "advisory definition YAML")
	input := f.String("input", "", "log file supported by the selected pack")
	startArg := f.String("start", "", "inclusive RFC3339 lower bound")
	endArg := f.String("end", "", "inclusive RFC3339 upper bound")
	out := f.String("out", "", "new output directory")
	analysisArg := f.String("analysis-time", "", "RFC3339 analysis clock (defaults to current UTC)")
	capRecords := f.Int("max-records", 10000, "maximum retained match records")
	if f.Parse(args) != nil || *packPath == "" || *input == "" || *startArg == "" || *endArg == "" || *out == "" || f.NArg() != 0 || *capRecords < 0 {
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
	if err = report.Write(*out, r); err != nil {
		removeCreatedEmptyDirectory(*out, created)
		fmt.Fprintln(os.Stderr, "output_write_error")
		return 3
	}
	fmt.Printf("Replay ready: %d match records; %d check hits; coverage %s; incident %s\n", result.TotalMatches, result.TotalHits, r.Coverage, r.Incident)
	return 0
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
