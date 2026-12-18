package casework

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

var ErrInvalid = errors.New("invalid case scope")
var ErrIO = errors.New("case scope I/O failure")

//go:embed scope-schema.json
var scopeSchema []byte
var schemaOnce sync.Once
var compiled *jsonschema.Schema
var compileErr error

type Target struct {
	MappingID  string  `json:"mapping_id"`
	AssetAlias *string `json:"asset_alias"`
}
type Scope struct {
	Schema         string    `json:"schema"`
	CaseID         string    `json:"case_id"`
	AdvisorySHA256 string    `json:"advisory_sha256"`
	Start          string    `json:"start"`
	End            string    `json:"end"`
	Targets        []Target  `json:"targets"`
	SHA256         string    `json:"-"`
	StartTime      time.Time `json:"-"`
	EndTime        time.Time `json:"-"`
}
type offlineLoader struct{}

func (offlineLoader) Load(string) (any, error) { return nil, ErrInvalid }

func LoadScope(path string) (Scope, error) {
	var scope Scope
	st, err := os.Lstat(path)
	if err != nil {
		return scope, ErrIO
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return scope, ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return scope, ErrIO
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return scope, ErrIO
	}
	if !os.SameFile(st, opened) {
		return scope, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return scope, ErrIO
	}
	if len(raw) == 0 || len(raw) > 65536 || !utf8.Valid(raw) {
		return scope, ErrInvalid
	}
	schemaOnce.Do(func() {
		var doc any
		doc, compileErr = jsonschema.UnmarshalJSON(bytes.NewReader(scopeSchema))
		if compileErr != nil {
			return
		}
		c := jsonschema.NewCompiler()
		c.UseLoader(offlineLoader{})
		c.AssertFormat()
		const uri = "urn:caselantern:case-scope"
		if compileErr = c.AddResource(uri, doc); compileErr != nil {
			return
		}
		compiled, compileErr = c.Compile(uri)
	})
	if compileErr != nil {
		return scope, ErrInvalid
	}
	var doc any
	if jsonv2.Unmarshal(raw, &doc) != nil || compiled.Validate(doc) != nil || jsonv2.Unmarshal(raw, &scope, jsonv2.RejectUnknownMembers(true)) != nil {
		return Scope{}, ErrInvalid
	}
	start, e1 := time.Parse(time.RFC3339Nano, scope.Start)
	end, e2 := time.Parse(time.RFC3339Nano, scope.End)
	if e1 != nil || e2 != nil || end.Before(start) {
		return Scope{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, target := range scope.Targets {
		if seen[target.MappingID] {
			return Scope{}, ErrInvalid
		}
		seen[target.MappingID] = true
	}
	sum := sha256.Sum256(raw)
	scope.SHA256 = hex.EncodeToString(sum[:])
	scope.StartTime = start.UTC()
	scope.EndTime = end.UTC()
	scope.Start = scope.StartTime.Format(time.RFC3339Nano)
	scope.End = scope.EndTime.Format(time.RFC3339Nano)
	return scope, nil
}

func Encode(v any) ([]byte, error) {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return nil, e
	}
	return append(b, '\n'), nil
}
func Digest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func UTC(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
func HasZone(v string) bool  { return strings.HasSuffix(v, "Z") || strings.LastIndexAny(v, "+-") > 9 }
