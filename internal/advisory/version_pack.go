package advisory

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

//go:embed version-schema.json
var versionSchemaBytes []byte
var versionSchemaOnce sync.Once
var versionSchema *jsonschema.Schema
var versionSchemaErr error
var semverRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
var cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type VersionRange struct {
	Introduced string
	Fixed      string
}
type VersionDefinition struct {
	ID, Version, Owner, Purpose, Advisory, Product string
	Ranges                                         []VersionRange
	SHA256                                         string
}

func LoadVersionPack(path string) (VersionDefinition, error) {
	data, err := readPackBytes(path)
	if err != nil {
		return VersionDefinition{}, err
	}
	return ParseVersionPack(data)
}

func ParseVersionPack(data []byte) (VersionDefinition, error) {
	var p VersionDefinition
	if len(data) == 0 || len(data) > MaxPackBytes || !utf8.Valid(data) {
		return p, ErrInvalidPack
	}
	var docs []yaml.Node
	if yaml.Load(data, &docs, yaml.WithUniqueKeys(), yaml.WithAllDocuments(), yaml.WithPlugin(loaderlimits.New(loaderlimits.DepthValue(maxDepth), loaderlimits.AliasValue(0)))) != nil || len(docs) != 1 {
		return p, ErrInvalidPack
	}
	root := docs[0]
	n := 0
	if inspectTree(&root, 0, &n) != nil || n > maxNodes || root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return p, ErrInvalidPack
	}
	var instance any
	if yaml.Load(data, &instance, yaml.WithUniqueKeys()) != nil || validateVersionSchema(instance) != nil {
		return p, ErrInvalidPack
	}
	fields, e := mapping(root.Content[0], "api", "id", "version", "owner", "purpose", "advisory", "product", "ranges")
	if e != nil {
		return p, ErrInvalidPack
	}
	for _, x := range []struct {
		name string
		dest *string
	}{{"id", &p.ID}, {"version", &p.Version}, {"owner", &p.Owner}, {"purpose", &p.Purpose}, {"advisory", &p.Advisory}, {"product", &p.Product}} {
		v, e := stringField(fields, x.name, true)
		if e != nil {
			return VersionDefinition{}, ErrInvalidPack
		}
		*x.dest = v
	}
	api, e := stringField(fields, "api", true)
	if e != nil || api != "version-advisory/v1alpha1" || !packIDPattern.MatchString(p.ID) || !versionPattern.MatchString(p.Version) || !identifierPattern.MatchString(p.Owner) || !identifierPattern.MatchString(p.Purpose) || !cveRE.MatchString(p.Advisory) || p.Product != "nodejs" {
		return VersionDefinition{}, ErrInvalidPack
	}
	node := fields["ranges"]
	if node == nil || node.Kind != yaml.SequenceNode || len(node.Content) < 1 || len(node.Content) > 32 {
		return VersionDefinition{}, ErrInvalidPack
	}
	for _, v := range node.Content {
		m, e := mapping(v, "introduced", "fixed")
		if e != nil {
			return VersionDefinition{}, ErrInvalidPack
		}
		a, e1 := stringField(m, "introduced", true)
		b, e2 := stringField(m, "fixed", true)
		cmp, e3 := CompareVersions(a, b)
		if e1 != nil || e2 != nil || e3 != nil || cmp >= 0 {
			return VersionDefinition{}, ErrInvalidPack
		}
		p.Ranges = append(p.Ranges, VersionRange{a, b})
	}
	sum := sha256.Sum256(data)
	p.SHA256 = hex.EncodeToString(sum[:])
	return p, nil
}
func validateVersionSchema(v any) error {
	versionSchemaOnce.Do(func() {
		doc, e := jsonschema.UnmarshalJSON(bytes.NewReader(versionSchemaBytes))
		if e != nil {
			versionSchemaErr = e
			return
		}
		c := jsonschema.NewCompiler()
		c.UseLoader(offlineLoader{})
		if e = c.AddResource("urn:caselantern:version-advisory", doc); e != nil {
			versionSchemaErr = e
			return
		}
		versionSchema, versionSchemaErr = c.Compile("urn:caselantern:version-advisory")
	})
	if versionSchemaErr != nil {
		return versionSchemaErr
	}
	return versionSchema.Validate(v)
}

func parseSemver(v string) ([]string, []string, error) {
	if len(v) > 128 {
		return nil, nil, errors.New("invalid version")
	}
	v = strings.TrimPrefix(v, "v")
	m := semverRE.FindStringSubmatch(v)
	if m == nil {
		return nil, nil, errors.New("invalid version")
	}
	core := m[1:4]
	var pre []string
	if m[4] != "" {
		pre = strings.Split(m[4], ".")
		for _, x := range pre {
			if numeric(x) && len(x) > 1 && x[0] == '0' {
				return nil, nil, errors.New("invalid version")
			}
		}
	}
	return core, pre, nil
}
func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func compareNumber(a, b string) int {
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return strings.Compare(a, b)
}

// CompareVersions implements semantic version ordering without integer overflow.
func CompareVersions(a, b string) (int, error) {
	ac, ap, e := parseSemver(a)
	if e != nil {
		return 0, e
	}
	bc, bp, e := parseSemver(b)
	if e != nil {
		return 0, e
	}
	for i := 0; i < 3; i++ {
		if c := compareNumber(ac[i], bc[i]); c != 0 {
			return c, nil
		}
	}
	if len(ap) == 0 && len(bp) > 0 {
		return 1, nil
	}
	if len(bp) == 0 && len(ap) > 0 {
		return -1, nil
	}
	for i := 0; i < len(ap) && i < len(bp); i++ {
		x, y := ap[i], bp[i]
		var c int
		if numeric(x) && numeric(y) {
			c = compareNumber(x, y)
		} else if numeric(x) {
			c = -1
		} else if numeric(y) {
			c = 1
		} else {
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c, nil
		}
	}
	if len(ap) < len(bp) {
		return -1, nil
	}
	if len(ap) > len(bp) {
		return 1, nil
	}
	return 0, nil
}
func (p VersionDefinition) Matches(version string) (bool, error) {
	for _, r := range p.Ranges {
		lower, e := CompareVersions(version, r.Introduced)
		if e != nil {
			return false, e
		}
		upper, e := CompareVersions(version, r.Fixed)
		if e != nil {
			return false, e
		}
		if lower >= 0 && upper < 0 {
			return true, nil
		}
	}
	return false, nil
}
