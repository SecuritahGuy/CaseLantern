package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/SecuritahGuy/caselantern/internal/report"
)

var version = "0.1.0"

func main() { os.Exit(run(os.Args[1:])) }
func run(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Println("caselantern 0.1.0\nUsage: caselantern version | import --input FILE --out DIR")
		return 0
	}
	if args[0] == "version" {
		fmt.Println("caselantern", version)
		return 0
	}
	if args[0] != "import" {
		fmt.Fprintln(os.Stderr, "usage: caselantern import --input FILE --out DIR")
		return 2
	}
	f := flag.NewFlagSet("import", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	input := f.String("input", "", "regular JSON input")
	out := f.String("out", "", "fresh output directory")
	if err := f.Parse(args[1:]); err != nil || *input == "" || *out == "" || f.NArg() != 0 {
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
		fmt.Fprintln(os.Stderr, "import_rejected:", safeError(err))
		return 2
	}
	if strings.Contains(*out, "..") {
		fmt.Fprintln(os.Stderr, "unsafe_output_path")
		return 3
	}
	if err = os.Mkdir(*out, 0700); err != nil {
		fmt.Fprintln(os.Stderr, "output_conflict_or_io_error")
		return 3
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(filepath.Join(*out, "report.json"))
			_ = os.Remove(filepath.Join(*out, "report.html"))
			_ = os.Remove(*out)
		}
	}()
	if err = report.Write(*out, r); err != nil {
		fmt.Fprintln(os.Stderr, "output_write_error")
		return 3
	}
	ok = true
	fmt.Printf("Report ready: %d unique records; coverage %s; incident %s\n", r.UniqueRecords, r.Coverage, r.Incident)
	return 0
}
func safeError(error) string { return "invalid_or_unsupported_input" }
