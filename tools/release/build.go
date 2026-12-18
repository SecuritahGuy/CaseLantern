// Command release builds deterministic, unsigned offline archives for the supported target matrix.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	appversion "github.com/SecuritahGuy/caselantern/internal/version"
)

type target struct{ os, arch string }
type buildInfo struct {
	Product      string `json:"product"`
	Version      string `json:"version"`
	Target       string `json:"target"`
	GoVersion    string `json:"go_version"`
	SourceCommit string `json:"source_commit"`
	CGOEnabled   bool   `json:"cgo_enabled"`
	Unsigned     bool   `json:"unsigned"`
}

var targets = []target{{"windows", "amd64"}, {"windows", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}}
var included = []string{"README.md", "CHANGELOG.md", "SECURITY.md", "ROADMAP.md", "go.mod", "go.sum", "docs", "packs",
	"reference/README.md", "reference/iis/full.json", "reference/iis/archives.json", "reference/evidence/windows-assessment-v1alpha1.json",
	"reference/case/scope.json", "reference/replay/iis.log", "reference/replay/nginx.jsonl", "reference/replay/nginx.expected.json", "reference/tomcat/response-integrity.json", "tools/windows/Export-CaseLanternEvidence.ps1", "tools/release/qualify.py"}

func main() { os.Exit(run()) }
func run() int {
	out := flag.String("out", "dist", "new output directory (must not already exist)")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./tools/release --out NEW-DIRECTORY")
		return 2
	}
	if err := build(*out); err != nil {
		fmt.Fprintln(os.Stderr, "release_build_failed:", err)
		return 1
	}
	return 0
}
func build(out string) error {
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("output path already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	commitBytes, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return fmt.Errorf("source commit unavailable")
	}
	commit := strings.TrimSpace(string(commitBytes))
	dirtyBytes, err := exec.Command("git", "status", "--porcelain").Output()
	if err != nil || strings.TrimSpace(string(dirtyBytes)) != "" {
		return fmt.Errorf("source worktree must be clean for release provenance")
	}
	goVersionBytes, err := exec.Command("go", "version").Output()
	if err != nil {
		return fmt.Errorf("Go toolchain unavailable")
	}
	goVersion := strings.TrimSpace(string(goVersionBytes))
	repo, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "caselantern-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	root := filepath.Join(tmp, "source")
	if err := snapshotCommit(repo, root, commit); err != nil {
		return err
	}
	archives := make(map[string][]byte, len(targets))
	for _, t := range targets {
		binName := "caselantern"
		if t.os == "windows" {
			binName += ".exe"
		}
		binary := filepath.Join(tmp, t.os+"-"+t.arch, binName)
		if err = os.MkdirAll(filepath.Dir(binary), 0700); err != nil {
			return err
		}
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", binary, "./cmd/caselantern")
		cmd.Dir = root
		cmd.Env = cleanBuildEnv(t)
		if output, buildErr := cmd.CombinedOutput(); buildErr != nil {
			return fmt.Errorf("%s/%s build failed: %s", t.os, t.arch, safeOutput(output))
		}
		if t.os == runtime.GOOS && t.arch == runtime.GOARCH {
			output, smokeErr := exec.Command(binary, "version").CombinedOutput()
			if smokeErr != nil || strings.TrimSpace(string(output)) != "caselantern "+appversion.Current {
				return fmt.Errorf("native executable smoke check failed")
			}
		}
		info := buildInfo{Product: "CaseLantern", Version: appversion.Current, Target: t.os + "/" + t.arch, GoVersion: goVersion, SourceCommit: commit, CGOEnabled: false, Unsigned: true}
		archiveName := fmt.Sprintf("caselantern_%s_%s_%s.zip", appversion.Current, t.os, t.arch)
		archive, archiveErr := makeArchive(root, binary, binName, info)
		if archiveErr != nil {
			return archiveErr
		}
		archives[archiveName] = archive
	}
	if err = os.Mkdir(out, 0700); err != nil {
		return err
	}
	var sums strings.Builder
	for _, name := range sortedKeys(archives) {
		data := archives[name]
		if err = os.WriteFile(filepath.Join(out, name), data, 0600); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	return os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(sums.String()), 0600)
}

// Read the pinned tree and its blobs directly, bypassing checkout filters and local files.
func snapshotCommit(repo, root, commit string) error {
	tree := exec.Command("git", "ls-tree", "-rz", commit)
	tree.Dir = repo
	entries, err := tree.Output()
	if err != nil {
		return err
	}
	for _, entry := range bytes.Split(bytes.TrimSuffix(entries, []byte{0}), []byte{0}) {
		header, name, found := strings.Cut(string(entry), "\t")
		fields := strings.Fields(header)
		local, pathErr := filepath.Localize(name)
		if !found || len(fields) != 3 || fields[1] != "blob" ||
			(fields[0] != "100644" && fields[0] != "100755") || pathErr != nil ||
			strings.ContainsAny(name, "\\:") {
			return fmt.Errorf("unsupported source tree entry")
		}
		blob := exec.Command("git", "cat-file", "blob", fields[2])
		blob.Dir = repo
		data, err := blob.Output()
		if err != nil {
			return err
		}
		dest := filepath.Join(root, local)
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func cleanBuildEnv(t target) []string {
	env := []string{}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GOOS=") || strings.HasPrefix(kv, "GOARCH=") || strings.HasPrefix(kv, "CGO_ENABLED=") || strings.HasPrefix(kv, "GOFLAGS=") || strings.HasPrefix(kv, "GOTOOLCHAIN=") || strings.HasPrefix(kv, "GOWORK=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GOOS="+t.os, "GOARCH="+t.arch, "CGO_ENABLED=0", "GOFLAGS=", "GOTOOLCHAIN=local", "GOWORK=off")
}
func safeOutput(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300]
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " ")
}
func makeArchive(root, binary, binName string, info buildInfo) ([]byte, error) {
	files := map[string][]byte{binName: nil}
	b, err := os.ReadFile(binary)
	if err != nil {
		return nil, err
	}
	files[binName] = b
	for _, name := range included {
		p := filepath.Join(root, name)
		st, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		if st.IsDir() {
			e = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				rel, re := filepath.Rel(root, path)
				if re != nil {
					return re
				}
				if d.IsDir() {
					return nil
				}
				if !d.Type().IsRegular() {
					return fmt.Errorf("non-regular distribution input")
				}
				data, readErr := os.ReadFile(path)
				if readErr != nil {
					return readErr
				}
				files[filepath.ToSlash(rel)] = data
				return nil
			})
			if e != nil {
				return nil, e
			}
		} else {
			if !st.Mode().IsRegular() {
				return nil, fmt.Errorf("non-regular distribution input")
			}
			data, re := os.ReadFile(p)
			if re != nil {
				return nil, re
			}
			files[name] = data
		}
	}
	manifest, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, err
	}
	files["BUILD.json"] = append(manifest, '\n')
	var mem bytes.Buffer
	zw := zip.NewWriter(&mem)
	for _, name := range sortedKeys(files) {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
		mode := os.FileMode(0644)
		if name == binName {
			mode = 0755
		}
		h.SetMode(mode)
		w, e := zw.CreateHeader(h)
		if e != nil {
			return nil, e
		}
		if _, e = w.Write(files[name]); e != nil {
			return nil, e
		}
	}
	if err = zw.Close(); err != nil {
		return nil, err
	}
	return mem.Bytes(), nil
}
func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
