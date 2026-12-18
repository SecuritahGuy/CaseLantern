package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
	"github.com/SecuritahGuy/caselantern/internal/report"
	appversion "github.com/SecuritahGuy/caselantern/internal/version"
)

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		return 0, errors.New("output limit exceeded")
	}
	return b.buf.Write(p)
}

func runNodeScan(args []string) int {
	f := flag.NewFlagSet("scan node", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var packOpt, nodeOpt, outOpt singleton
	f.Var(&packOpt, "pack", "version advisory")
	f.Var(&nodeOpt, "node", "absolute Node executable")
	f.Var(&outOpt, "out", "new output directory")
	if f.Parse(args) != nil || f.NArg() != 0 || !packOpt.set || !nodeOpt.set || !outOpt.set || packOpt.invalid || nodeOpt.invalid || outOpt.invalid || !filepath.IsAbs(nodeOpt.value) {
		fmt.Fprintln(os.Stderr, "scan_usage_error")
		return 2
	}
	pack, err := advisory.LoadVersionPack(packOpt.value)
	if err != nil {
		if advisory.IsFileError(err) {
			fmt.Fprintln(os.Stderr, "pack_io_error")
			return 3
		}
		fmt.Fprintln(os.Stderr, "pack_rejected")
		return 2
	}
	st, err := os.Lstat(nodeOpt.value)
	if err != nil {
		fmt.Fprintln(os.Stderr, "node_io_error")
		return 3
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		fmt.Fprintln(os.Stderr, "node_rejected")
		return 2
	}
	file, err := os.Open(nodeOpt.value)
	if err != nil {
		fmt.Fprintln(os.Stderr, "node_io_error")
		return 3
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(st, opened) {
		file.Close()
		fmt.Fprintln(os.Stderr, "node_rejected")
		return 2
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, (1<<30)+1))
	closeErr := file.Close()
	if err != nil || closeErr != nil || n > 1<<30 {
		fmt.Fprintln(os.Stderr, "node_io_error")
		return 3
	}
	nodeSHA := hex.EncodeToString(h.Sum(nil))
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nodeOpt.value, "--version")
	// Node-specific environment hooks can load code; do not pass them to the version probe.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "NODE_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.WaitDelay = time.Second
	out := &limitedBuffer{limit: 256}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if err = cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "node_observation_unavailable")
		return 3
	}
	raw := out.buf.Bytes()
	observed := strings.TrimSpace(string(raw))
	matched, err := pack.Matches(observed)
	if err != nil {
		fmt.Fprintln(os.Stderr, "node_observation_rejected")
		return 2
	}
	versionSHA := sha256.Sum256(raw)
	result := "outside_listed_ranges"
	findings := []report.Finding{}
	if matched {
		result = "within_affected_range"
		findings = append(findings, report.Finding{ID: "finding-000001", Family: "runtime", Kind: "affected_version", IdentityStrength: "weak", Classifications: []string{"affected_version"}, References: []report.Reference{{Pointer: "/catalog/observed_version", Alias: "version-001"}}})
	}
	r := report.Report{Schema: "advisory-report/v1alpha1", EngineVersion: appversion.Current, SourceKind: "node_local_version", SourceSchema: "node-version-observation/v1alpha1", CollectedAt: time.Now().UTC().Format(time.RFC3339Nano), InputSHA256: hex.EncodeToString(versionSHA[:]), Coverage: "read_as_reported", Incident: "undetermined", UniqueRecords: len(findings), Findings: findings, Sources: []report.CoverageSource{{Source: "node.local-version", Status: "read_as_reported"}}, Catalog: map[string]string{"advisory_id": pack.Advisory, "version_pack_id": pack.ID, "version_pack_version": pack.Version, "version_pack_sha256": pack.SHA256, "observed_version": observed, "version_result": result, "executable_sha256": nodeSHA}, Applicability: "unknown", Change: "unknown", Restart: "unknown", Verification: "unknown", Limitations: []string{"selected_binary_only", "version_claim_unauthenticated", "vendor_backports_not_determined", "running_process_versions_not_checked", "no_exploitation_conclusion"}}
	if err = report.Write(outOpt.value, r); err != nil {
		fmt.Fprintln(os.Stderr, "output_io_error")
		return 3
	}
	success = true
	fmt.Printf("Node version: %s; result: %s; incident undetermined\n", observed, result)
	return 0
}
