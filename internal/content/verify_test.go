package content

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T, manifest Manifest, data []byte, policy TrustPolicy) (string, string) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sigBytes, _ := json.Marshal(Signature{KeyID: "training-key", Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBytes))})
	if len(policy.Keys) == 0 {
		policy.Keys = []TrustedKey{{ID: "training-key", PublicKey: base64.StdEncoding.EncodeToString(pub)}}
	}
	policyBytes, _ := json.Marshal(policy)
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.zip")
	file, err := os.Create(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)
	for name, body := range map[string][]byte{"manifest.json": manifestBytes, "signature.json": sigBytes, manifest.Files[0].Path: data} {
		w, e := zw.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write(body); e != nil {
			t.Fatal(e)
		}
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	trustPath := filepath.Join(dir, "trust.json")
	if err = os.WriteFile(trustPath, policyBytes, 0600); err != nil {
		t.Fatal(err)
	}
	return bundlePath, trustPath
}
func validFixture(t *testing.T) (string, string) {
	t.Helper()
	data := []byte("synthetic advisory pack\n")
	sum := sha256.Sum256(data)
	m := Manifest{API: "caselantern-content/v1alpha1", ID: "training-pack", Version: "1.2.0", Owner: "response-team", Upstream: []string{"https://example.invalid/source"}, ReviewedAt: "2026-12-01T00:00:00Z", ExpiresAt: "2027-12-01T00:00:00Z", Compatibility: []string{"caselantern>=0.6.0"}, Files: []File{{Path: "packs/training.yaml", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}}}
	p := TrustPolicy{RevocationCheckedAt: "2026-12-15T00:00:00Z", RevocationValidUntil: "2026-12-17T00:00:00Z", MinimumVersions: map[string]string{"training-pack": "1.0.0"}}
	return fixture(t, m, data, p)
}
func TestVerifySignedBundle(t *testing.T) {
	b, p := validFixture(t)
	r, err := Verify(b, p, testNow)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if r.BundleSHA256 != hex.EncodeToString(digest[:]) || r.BundleSHA256 == r.ManifestSHA256 || r.EvaluatedAt != testNow.Format(time.RFC3339Nano) {
		t.Fatalf("wrong bundle provenance: %+v", r)
	}
	if r.Manifest.ID != "training-pack" || r.Files != 1 || r.KeyID != "training-key" {
		t.Fatalf("unexpected result: %+v", r)
	}
}
func TestVerifyRejectsTamperStaleRevocationAndDowngrade(t *testing.T) {
	t.Run("tampered", func(t *testing.T) {
		b, p := validFixture(t)
		rewriteBundle(t, b, func(entries map[string][]byte) { entries["packs/training.yaml"] = []byte("altered advisory content\n") })
		var err error
		if _, err = Verify(b, p, testNow); err == nil {
			t.Fatal("altered member accepted")
		}
	})
	for name, mutate := range map[string]func(*Manifest, *TrustPolicy){"expired": func(m *Manifest, _ *TrustPolicy) { m.ExpiresAt = "2026-12-15T00:00:00Z" }, "downgrade": func(m *Manifest, p *TrustPolicy) { p.MinimumVersions[m.ID] = "2.0.0" }, "wrong-key": func(_ *Manifest, p *TrustPolicy) {
		p.Keys = []TrustedKey{{ID: "training-key", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Revoked: false}}
	}, "stale-policy": func(_ *Manifest, p *TrustPolicy) { p.RevocationValidUntil = "2026-12-16T11:59:59Z" }} {
		t.Run(name, func(t *testing.T) {
			data := []byte("synthetic advisory pack\n")
			sum := sha256.Sum256(data)
			m := Manifest{API: "caselantern-content/v1alpha1", ID: "training-pack", Version: "1.2.0", Owner: "team", Upstream: []string{"source"}, ReviewedAt: "2026-12-01T00:00:00Z", ExpiresAt: "2027-12-01T00:00:00Z", Compatibility: []string{"caselantern>=0.6.0"}, Files: []File{{Path: "packs/training.yaml", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}}}
			p := TrustPolicy{RevocationCheckedAt: "2026-12-15T00:00:00Z", RevocationValidUntil: "2026-12-17T00:00:00Z", MinimumVersions: map[string]string{"training-pack": "1.0.0"}}
			mutate(&m, &p)
			b, trust := fixture(t, m, data, p)
			if _, err := Verify(b, trust, testNow); err == nil {
				t.Fatal("invalid bundle accepted")
			}
		})
	}
}

func TestVerifyRejectsUnknownSignerAndUnlistedMember(t *testing.T) {
	for name, edit := range map[string]func(map[string][]byte){"wrong-signer": func(entries map[string][]byte) {
		var s Signature
		if json.Unmarshal(entries["signature.json"], &s) != nil {
			panic("fixture signature invalid")
		}
		s.KeyID = "unknown-key"
		entries["signature.json"], _ = json.Marshal(s)
	}, "unlisted-file": func(entries map[string][]byte) { entries["extra.txt"] = []byte("not in manifest") }} {
		t.Run(name, func(t *testing.T) {
			b, p := validFixture(t)
			rewriteBundle(t, b, edit)
			if _, err := Verify(b, p, testNow); err == nil {
				t.Fatal("invalid bundle accepted")
			}
		})
	}
}

func TestStrictJSONRejectsDuplicatesAndArchivePathEscape(t *testing.T) {
	var m Manifest
	if strictJSON([]byte(`{"api":"a","api":"b"}`), &m) == nil {
		t.Fatal("duplicate key accepted")
	}
	data := []byte("synthetic advisory pack\n")
	sum := sha256.Sum256(data)
	m = Manifest{API: "caselantern-content/v1alpha1", ID: "training-pack", Version: "1.2.0", Owner: "team", Upstream: []string{"source"}, ReviewedAt: "2026-12-01T00:00:00Z", ExpiresAt: "2027-12-01T00:00:00Z", Compatibility: []string{"caselantern"}, Files: []File{{Path: "../escape.yaml", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}}}
	p := TrustPolicy{RevocationCheckedAt: "2026-12-15T00:00:00Z", RevocationValidUntil: "2026-12-17T00:00:00Z"}
	b, trust := fixture(t, m, data, p)
	if _, err := Verify(b, trust, testNow); err == nil {
		t.Fatal("path escape accepted")
	}
}

func rewriteBundle(t *testing.T, name string, edit func(map[string][]byte)) {
	t.Helper()
	zr, err := zip.OpenReader(name)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string][]byte{}
	for _, f := range zr.File {
		r, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(r)
		_ = r.Close()
		if e != nil {
			t.Fatal(e)
		}
		entries[f.Name] = b
	}
	_ = zr.Close()
	edit(entries)
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for n, b := range entries {
		w, e := zw.Create(n)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTrustRequiresExplicitRevocationFlag(t *testing.T) {
	bundle, trust := validFixture(t)
	raw, err := os.ReadFile(trust)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, replacement string
		ok                bool
	}{
		{"missing", "", false},
		{"null", `,"revoked":null`, false},
		{"false", `,"revoked":false`, true},
		{"true", `,"revoked":true`, false},
		{"wrong case", `,"Revoked":false`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(trust, bytes.Replace(raw, []byte(`,"revoked":false`), []byte(tc.replacement), 1), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Verify(bundle, trust, testNow)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected verification error: %v", err)
			}
		})
	}
}

func TestRejectsInvalidVersionFloorsForAnyBundleID(t *testing.T) {
	bundle, trust := validFixture(t)
	raw, err := os.ReadFile(trust)
	if err != nil {
		t.Fatal(err)
	}
	for _, floor := range []string{`""`, `"1.02.0"`, `null`, `"18446744073709551616"`} {
		edited := bytes.Replace(raw, []byte(`"training-pack":"1.0.0"`), []byte(`"another-bundle":`+floor), 1)
		if err := os.WriteFile(trust, edited, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(bundle, trust, testNow); err == nil {
			t.Fatalf("accepted invalid floor %s", floor)
		}
	}
}

func TestManifestFileRequiresExplicitSize(t *testing.T) {
	for _, tc := range []struct {
		size string
		ok   bool
	}{
		{"", false}, {`,"size":null`, false}, {`,"size":0`, true},
	} {
		var member File
		err := strictJSON([]byte(`{"path":"empty.txt","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`+tc.size+"}"), &member)
		if (err == nil) != tc.ok {
			t.Fatalf("size field %q: %v", tc.size, err)
		}
	}
}
