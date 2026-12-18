package advisory

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

//go:embed schema.json
var schemaFS embed.FS

var schemaOnce sync.Once
var packSchema *jsonschema.Schema
var schemaErr error

const (
	MaxPackBytes = 1 << 20
	maxDepth     = 16
	maxNodes     = 4096
	maxScalar    = 512
	maxChecks    = 128
)

var (
	ErrUnsupportedVersion = errors.New("unsupported advisory definition version")
	ErrInvalidPack        = errors.New("invalid advisory definition")
	packIDPattern         = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$`)
	identifierPattern     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[._-][A-Za-z0-9]+)*$`)
	versionPattern        = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

// SupportedProvider reports the review family registered for an evidence source.
func SupportedProvider(source, review string) bool {
	switch source {
	case "iis.w3c":
		return review == "windows.iis.servicing"
	case "nginx.jsonl":
		return review == "linux.nginx.servicing"
	default:
		return false
	}
}

type Check struct {
	ID    string
	Field string
	Value string
	IP    netip.Addr
}

type Definition struct {
	API     string
	ID      string
	Version string
	Owner   string
	Purpose string
	Source  string
	Checks  []Check
	Review  string
}

type Pack struct {
	Definition Definition
	SHA256     string
}

type FileError struct{ err error }

func (e *FileError) Error() string { return "pack I/O failure" }
func (e *FileError) Unwrap() error { return e.err }

func IsFileError(err error) bool {
	var target *FileError
	return errors.As(err, &target)
}

func readPackBytes(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, &FileError{err: err}
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrInvalidPack
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, &FileError{err: err}
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, &FileError{err: err}
	}
	if !os.SameFile(info, opened) {
		return nil, ErrInvalidPack
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxPackBytes+1))
	if err != nil {
		return nil, &FileError{err: err}
	}
	return data, nil
}
func Load(path string) (Pack, error) {
	data, err := readPackBytes(path)
	if err != nil {
		return Pack{}, err
	}
	return Parse(data)
}

// LoadForValidation reads the original bytes once before selecting a supported contract.
func LoadForValidation(path string) (Pack, *VersionDefinition, error) {
	data, err := readPackBytes(path)
	if err != nil {
		return Pack{}, nil, err
	}
	p, err := Parse(data)
	if err == nil {
		return p, nil, nil
	}
	v, err := ParseVersionPack(data)
	if err == nil {
		return Pack{}, &v, nil
	}
	return Pack{}, nil, ErrInvalidPack
}

func Parse(data []byte) (Pack, error) {
	if len(data) == 0 || len(data) > MaxPackBytes || !utf8.Valid(data) {
		return Pack{}, ErrInvalidPack
	}
	var documents []yaml.Node
	loaderOptions := []yaml.Option{
		yaml.WithUniqueKeys(),
		yaml.WithAllDocuments(),
		yaml.WithPlugin(loaderlimits.New(loaderlimits.DepthValue(maxDepth), loaderlimits.AliasValue(0))),
	}
	if err := yaml.Load(data, &documents, loaderOptions...); err != nil || len(documents) != 1 {
		return Pack{}, ErrInvalidPack
	}
	root := documents[0]
	nodes := 0
	if err := inspectTree(&root, 0, &nodes); err != nil || nodes > maxNodes {
		return Pack{}, ErrInvalidPack
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return Pack{}, ErrInvalidPack
	}
	var instance any
	if err := yaml.Load(data, &instance, yaml.WithUniqueKeys()); err != nil || validateSchema(instance) != nil {
		return Pack{}, ErrInvalidPack
	}
	fields, err := mapping(root.Content[0], "api", "id", "version", "owner", "purpose", "source", "checks", "review")
	if err != nil {
		return Pack{}, ErrInvalidPack
	}
	api, err := stringField(fields, "api", true)
	if err != nil {
		return Pack{}, ErrInvalidPack
	}
	if api != "advisory/v1alpha1" {
		return Pack{}, ErrUnsupportedVersion
	}
	definition := Definition{API: api}
	if definition.ID, err = stringField(fields, "id", true); err != nil || len(definition.ID) > 128 || !packIDPattern.MatchString(definition.ID) {
		return Pack{}, ErrInvalidPack
	}
	if definition.Version, err = stringField(fields, "version", true); err != nil || !versionPattern.MatchString(definition.Version) {
		return Pack{}, ErrInvalidPack
	}
	if definition.Owner, err = stringField(fields, "owner", true); err != nil || len(definition.Owner) > 128 || !identifierPattern.MatchString(definition.Owner) {
		return Pack{}, ErrInvalidPack
	}
	if definition.Purpose, err = stringField(fields, "purpose", true); err != nil || len(definition.Purpose) > 128 || !identifierPattern.MatchString(definition.Purpose) {
		return Pack{}, ErrInvalidPack
	}
	if definition.Source, err = stringField(fields, "source", true); err != nil {
		return Pack{}, ErrInvalidPack
	}
	if definition.Review, err = stringField(fields, "review", true); err != nil {
		return Pack{}, ErrInvalidPack
	}
	if !SupportedProvider(definition.Source, definition.Review) {
		return Pack{}, ErrInvalidPack
	}
	checksNode := fields["checks"]
	if checksNode == nil || checksNode.Kind != yaml.SequenceNode || len(checksNode.Content) == 0 || len(checksNode.Content) > maxChecks {
		return Pack{}, ErrInvalidPack
	}
	definition.Checks = make([]Check, 0, len(checksNode.Content))
	seenIDs := make(map[string]bool, len(checksNode.Content))
	for _, node := range checksNode.Content {
		checkFields, mapErr := mapping(node, "id", "field", "equals")
		if mapErr != nil {
			return Pack{}, ErrInvalidPack
		}
		var check Check
		if check.ID, err = stringField(checkFields, "id", true); err != nil || len(check.ID) > 128 || !identifierPattern.MatchString(check.ID) || seenIDs[check.ID] {
			return Pack{}, ErrInvalidPack
		}
		seenIDs[check.ID] = true
		if check.Field, err = stringField(checkFields, "field", true); err != nil {
			return Pack{}, ErrInvalidPack
		}
		if check.Value, err = stringField(checkFields, "equals", true); err != nil || check.Value == "" {
			return Pack{}, ErrInvalidPack
		}
		switch check.Field {
		case "client.ip":
			check.IP, err = netip.ParseAddr(check.Value)
			if err != nil {
				return Pack{}, ErrInvalidPack
			}
			check.IP = check.IP.Unmap()
			check.Value = check.IP.String()
		case "user_agent":
			if len(check.Value) > 256 || strings.IndexFunc(check.Value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
				return Pack{}, ErrInvalidPack
			}
		default:
			return Pack{}, ErrInvalidPack
		}
		definition.Checks = append(definition.Checks, check)
	}
	sum := sha256.Sum256(data)
	return Pack{Definition: definition, SHA256: hex.EncodeToString(sum[:])}, nil
}

func validateSchema(instance any) error {
	schemaOnce.Do(func() {
		data, err := schemaFS.ReadFile("schema.json")
		if err != nil {
			schemaErr = err
			return
		}
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
		if err != nil {
			schemaErr = err
			return
		}
		compiler := jsonschema.NewCompiler()
		compiler.UseLoader(offlineLoader{})
		compiler.AssertFormat()
		const schemaURL = "urn:caselantern:schema:advisory-pack:v1alpha1"
		if err = compiler.AddResource(schemaURL, doc); err != nil {
			schemaErr = err
			return
		}
		packSchema, schemaErr = compiler.Compile(schemaURL)
	})
	if schemaErr != nil {
		return fmt.Errorf("schema unavailable")
	}
	return packSchema.Validate(instance)
}

type offlineLoader struct{}

func (offlineLoader) Load(string) (any, error) {
	return nil, errors.New("remote schema references are disabled")
}

func inspectTree(node *yaml.Node, depth int, count *int) error {
	*count++
	if depth > maxDepth || *count > maxNodes || node.Anchor != "" || node.Kind == yaml.AliasNode || node.Style&yaml.TaggedStyle != 0 {
		return ErrInvalidPack
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if node.Tag != "" {
			return ErrInvalidPack
		}
	case yaml.MappingNode:
		if node.Tag != "!!map" {
			return ErrInvalidPack
		}
	case yaml.SequenceNode:
		if node.Tag != "!!seq" {
			return ErrInvalidPack
		}
	case yaml.ScalarNode:
		if len(node.Value) > maxScalar {
			return ErrInvalidPack
		}
		if node.Tag != "!!str" && node.Tag != "!!int" && node.Tag != "!!float" && node.Tag != "!!bool" && node.Tag != "!!null" {
			return ErrInvalidPack
		}
	default:
		return ErrInvalidPack
	}
	for _, child := range node.Content {
		if err := inspectTree(child, depth+1, count); err != nil {
			return err
		}
	}
	return nil
}

func mapping(node *yaml.Node, allowed ...string) (map[string]*yaml.Node, error) {
	if node == nil || node.Kind != yaml.MappingNode || len(node.Content)%2 != 0 {
		return nil, ErrInvalidPack
	}
	allow := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		allow[key] = true
	}
	result := make(map[string]*yaml.Node, len(allowed))
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" || !allow[key.Value] {
			return nil, ErrInvalidPack
		}
		if _, duplicate := result[key.Value]; duplicate {
			return nil, ErrInvalidPack
		}
		result[key.Value] = value
	}
	return result, nil
}

func stringField(fields map[string]*yaml.Node, name string, required bool) (string, error) {
	node, exists := fields[name]
	if !exists {
		if required {
			return "", ErrInvalidPack
		}
		return "", nil
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" || strings.TrimSpace(node.Value) == "" || len(node.Value) > maxScalar {
		return "", ErrInvalidPack
	}
	return node.Value, nil
}
