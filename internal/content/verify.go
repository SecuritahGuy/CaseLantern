// Package content verifies offline, signed advisory content bundles.
package content

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

const maxBundle = 64 << 20
const maxManifest = 1 << 20
const maxFiles = 128

var ErrInvalid = errors.New("invalid content bundle or trust policy")

type Manifest struct {
	API           string   `json:"api"`
	ID            string   `json:"id"`
	Version       string   `json:"version"`
	Owner         string   `json:"owner"`
	Upstream      []string `json:"upstream_sources"`
	ReviewedAt    string   `json:"reviewed_at"`
	ExpiresAt     string   `json:"expires_at"`
	Compatibility []string `json:"compatibility"`
	Files         []File   `json:"files"`
}
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type Signature struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}
type TrustPolicy struct {
	RevocationCheckedAt  string            `json:"revocation_checked_at"`
	RevocationValidUntil string            `json:"revocation_valid_until"`
	Keys                 []TrustedKey      `json:"keys"`
	MinimumVersions      map[string]string `json:"minimum_versions"`
}
type TrustedKey struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key_ed25519"`
	Revoked   bool   `json:"revoked"`
}

func (item *TrustedKey) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return ErrInvalid
	}
	for name := range fields {
		switch name {
		case "id", "public_key_ed25519", "revoked":
		default:
			return ErrInvalid
		}
	}
	switch string(fields["revoked"]) {
	case "false", "true":
	default:
		return ErrInvalid
	}
	type wire TrustedKey
	return strictJSON(raw, (*wire)(item))
}

type Result struct {
	BundleSHA256   string   `json:"bundle_sha256"`
	EvaluatedAt    string   `json:"evaluated_at"`
	Manifest       Manifest `json:"manifest"`
	KeyID          string   `json:"key_id"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	Files          int      `json:"files_verified"`
	Bytes          int64    `json:"bytes_verified"`
}

// Verify reads a zip bundle without extracting it. It verifies policy freshness, signer trust,
// signature, expiry, downgrade floor, exact archive membership and every declared digest.
func Verify(bundlePath, trustPath string, now time.Time) (Result, error) {
	var bad Result
	b, err := readBounded(bundlePath, maxBundle)
	if err != nil {
		return bad, err
	}
	t, err := readBounded(trustPath, maxManifest)
	if err != nil {
		return bad, err
	}
	var policy TrustPolicy
	if strictJSON(t, &policy) != nil {
		return bad, ErrInvalid
	}
	for id, floor := range policy.MinimumVersions {
		if !safeID.MatchString(id) || !safeVersion(floor) {
			return bad, ErrInvalid
		}
	}
	checked, e1 := time.Parse(time.RFC3339, policy.RevocationCheckedAt)
	validUntil, e2 := time.Parse(time.RFC3339, policy.RevocationValidUntil)
	if e1 != nil || e2 != nil || checked.After(now) || !validUntil.After(now) || validUntil.Before(checked) {
		return bad, ErrInvalid
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(zr.File) < 2 || len(zr.File) > maxFiles+2 {
		return bad, ErrInvalid
	}
	entries := make(map[string][]byte, len(zr.File))
	var expanded uint64
	for _, f := range zr.File {
		name := f.Name
		if name == "" || strings.Contains(name, "\\") || path.IsAbs(name) || path.Clean(name) != name || name == "." || strings.HasPrefix(name, "../") || strings.Contains(name, ":") || f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 || f.UncompressedSize64 > maxBundle {
			return bad, ErrInvalid
		}
		expanded += f.UncompressedSize64
		if expanded > maxBundle {
			return bad, ErrInvalid
		}
		if _, exists := entries[name]; exists {
			return bad, ErrInvalid
		}
		r, er := f.Open()
		if er != nil {
			return bad, ErrInvalid
		}
		data, er := io.ReadAll(io.LimitReader(r, maxBundle+1))
		closeErr := r.Close()
		if er != nil || closeErr != nil || len(data) > maxBundle {
			return bad, ErrInvalid
		}
		entries[name] = data
	}
	manifestBytes, mok := entries["manifest.json"]
	sigBytes, sok := entries["signature.json"]
	if !mok || !sok || len(manifestBytes) > maxManifest {
		return bad, ErrInvalid
	}
	var manifest Manifest
	var sig Signature
	if strictJSON(manifestBytes, &manifest) != nil || strictJSON(sigBytes, &sig) != nil {
		return bad, ErrInvalid
	}
	if validateManifest(manifest, now) != nil {
		return bad, ErrInvalid
	}
	key, found := findKey(policy.Keys, sig.KeyID)
	if !found || key.Revoked {
		return bad, ErrInvalid
	}
	pub, pe := base64.StdEncoding.DecodeString(key.PublicKey)
	signed, se := base64.StdEncoding.DecodeString(sig.Signature)
	if pe != nil || len(pub) != ed25519.PublicKeySize || se != nil || !ed25519.Verify(ed25519.PublicKey(pub), manifestBytes, signed) {
		return bad, ErrInvalid
	}
	if floor := policy.MinimumVersions[manifest.ID]; floor != "" && compareVersion(manifest.Version, floor) < 0 {
		return bad, ErrInvalid
	}
	want := make(map[string]File, len(manifest.Files))
	for _, f := range manifest.Files {
		if _, exists := want[f.Path]; exists {
			return bad, ErrInvalid
		}
		want[f.Path] = f
	}
	if len(policy.Keys) == 0 {
		return bad, ErrInvalid
	}
	keyIDs := map[string]bool{}
	for _, k := range policy.Keys {
		if k.ID == "" || keyIDs[k.ID] {
			return bad, ErrInvalid
		}
		keyIDs[k.ID] = true
	}
	if len(entries) != len(want)+2 {
		return bad, ErrInvalid
	}
	paths := make([]string, 0, len(want))
	for name := range want {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	var total int64
	for _, name := range paths {
		data, ok := entries[name]
		f := want[name]
		if !ok || int64(len(data)) != f.Size {
			return bad, ErrInvalid
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return bad, ErrInvalid
		}
		total += int64(len(data))
		if total > maxBundle {
			return bad, ErrInvalid
		}
	}
	for name := range entries {
		if name != "manifest.json" && name != "signature.json" {
			if _, ok := want[name]; !ok {
				return bad, ErrInvalid
			}
		}
	}
	sum := sha256.Sum256(manifestBytes)
	bundleSum := sha256.Sum256(b)
	return Result{BundleSHA256: hex.EncodeToString(bundleSum[:]), EvaluatedAt: now.UTC().Format(time.RFC3339Nano), Manifest: manifest, KeyID: sig.KeyID, ManifestSHA256: hex.EncodeToString(sum[:]), Files: len(want), Bytes: total}, nil
}

func validateManifest(m Manifest, now time.Time) error {
	if m.API != "caselantern-content/v1alpha1" || !safeID.MatchString(m.ID) || !safeVersion(m.Version) || strings.TrimSpace(m.Owner) == "" || strings.TrimSpace(m.Owner) != m.Owner || len(m.Owner) > 256 || len(m.Files) == 0 || len(m.Files) > maxFiles || len(m.Upstream) == 0 || len(m.Upstream) > 64 || len(m.Compatibility) == 0 || len(m.Compatibility) > 64 {
		return ErrInvalid
	}
	for _, ref := range m.Upstream {
		if strings.TrimSpace(ref) == "" || len(ref) > 2048 {
			return ErrInvalid
		}
	}
	for _, label := range m.Compatibility {
		if strings.TrimSpace(label) == "" || len(label) > 256 {
			return ErrInvalid
		}
	}
	reviewed, e1 := time.Parse(time.RFC3339, m.ReviewedAt)
	expires, e2 := time.Parse(time.RFC3339, m.ExpiresAt)
	if e1 != nil || e2 != nil || reviewed.After(now) || !expires.After(now) || !expires.After(reviewed) {
		return ErrInvalid
	}
	for _, f := range m.Files {
		if f.Path == "" || len(f.Path) > 512 || path.IsAbs(f.Path) || strings.Contains(f.Path, "\\") || path.Clean(f.Path) != f.Path || strings.HasPrefix(f.Path, "../") || strings.Contains(f.Path, ":") || f.Size < 0 || f.Size > maxBundle || !digestPattern.MatchString(f.SHA256) {
			return ErrInvalid
		}
	}
	return nil
}

var safeID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func safeVersion(s string) bool { return versionParts(s) != nil }
func versionParts(s string) []uint64 {
	p := strings.Split(s, ".")
	if len(p) < 1 || len(p) > 4 {
		return nil
	}
	out := make([]uint64, len(p))
	for i, v := range p {
		if v == "" || strings.TrimLeft(v, "0123456789") != "" || (len(v) > 1 && v[0] == '0') {
			return nil
		}
		var n uint64
		if _, e := fmt.Sscanf(v, "%d", &n); e != nil {
			return nil
		}
		out[i] = n
	}
	return out
}
func compareVersion(a, b string) int {
	x, y := versionParts(a), versionParts(b)
	if x == nil || y == nil {
		return -1
	}
	n := len(x)
	if len(y) > n {
		n = len(y)
	}
	for i := 0; i < n; i++ {
		var p, q uint64
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p < q {
			return -1
		}
		if p > q {
			return 1
		}
	}
	return 0
}
func findKey(keys []TrustedKey, id string) (TrustedKey, bool) {
	for _, k := range keys {
		if k.ID == id {
			return k, true
		}
	}
	return TrustedKey{}, false
}

func strictJSON(data []byte, out any) error {
	if hasDuplicateJSONKeys(data) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return ErrInvalid
	}
	return nil
}
func hasDuplicateJSONKeys(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func() bool
	value = func() bool {
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					k, err := d.Token()
					if err != nil {
						return false
					}
					key, ok := k.(string)
					if !ok || seen[key] {
						return true
					}
					seen[key] = true
					if value() {
						return true
					}
				}
				_, err = d.Token()
				return err != nil
			case '[':
				for d.More() {
					if value() {
						return true
					}
				}
				_, err = d.Token()
				return err != nil
			}
		}
		return false
	}
	if value() {
		return true
	}
	_, err := d.Token()
	return err == nil
}
func readBounded(name string, limit int64) ([]byte, error) {
	st, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, ErrInvalid
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, ErrInvalid
	}
	return b, nil
}
