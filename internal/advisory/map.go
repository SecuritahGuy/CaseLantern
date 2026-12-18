package advisory

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

//go:embed map-schema.json
var mapSchemaBytes []byte

var mapSchemaOnce sync.Once
var mapSchema *jsonschema.Schema
var mapSchemaError error
var ErrInvalidMap = errors.New("invalid advisory map")

type Mapping struct {
	ID, Source, Review, PackID, PackVersion, PackSHA256 string
}

type AdvisoryMap struct {
	AdvisoryID, Revision, SHA256 string
	Mappings                     []Mapping
}

type Binding struct {
	AdvisoryID, Revision, SHA256, MappingID string
}

func LoadMap(path string) (AdvisoryMap, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return AdvisoryMap{}, &FileError{err: err}
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return AdvisoryMap{}, ErrInvalidMap
	}
	f, err := os.Open(path)
	if err != nil {
		return AdvisoryMap{}, &FileError{err: err}
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return AdvisoryMap{}, &FileError{err: err}
	}
	if !os.SameFile(info, opened) {
		return AdvisoryMap{}, ErrInvalidMap
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxPackBytes+1))
	if err != nil {
		return AdvisoryMap{}, &FileError{err: err}
	}
	return ParseMap(data)
}

func ParseMap(data []byte) (AdvisoryMap, error) {
	var result AdvisoryMap
	if len(data) == 0 || len(data) > MaxPackBytes || !utf8.Valid(data) {
		return result, ErrInvalidMap
	}
	var docs []yaml.Node
	if err := yaml.Load(data, &docs, yaml.WithUniqueKeys(), yaml.WithAllDocuments(), yaml.WithPlugin(loaderlimits.New(loaderlimits.DepthValue(maxDepth), loaderlimits.AliasValue(0)))); err != nil || len(docs) != 1 {
		return result, ErrInvalidMap
	}
	root := docs[0]
	nodes := 0
	if inspectTree(&root, 0, &nodes) != nil || nodes > maxNodes || root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return result, ErrInvalidMap
	}
	var instance any
	if yaml.Load(data, &instance, yaml.WithUniqueKeys()) != nil || validateMapSchema(instance) != nil {
		return result, ErrInvalidMap
	}
	fields, err := mapping(root.Content[0], "api", "advisory_id", "revision", "mappings")
	if err != nil {
		return result, ErrInvalidMap
	}
	if api, e := stringField(fields, "api", true); e != nil || api != "advisory-map/v1alpha1" {
		return result, ErrInvalidMap
	}
	if result.AdvisoryID, err = stringField(fields, "advisory_id", true); err != nil {
		return AdvisoryMap{}, ErrInvalidMap
	}
	if result.Revision, err = stringField(fields, "revision", true); err != nil {
		return AdvisoryMap{}, ErrInvalidMap
	}
	list := fields["mappings"]
	if list == nil || list.Kind != yaml.SequenceNode || len(list.Content) < 1 || len(list.Content) > 32 {
		return AdvisoryMap{}, ErrInvalidMap
	}
	ids, packs, digests := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, node := range list.Content {
		m, e := mapping(node, "id", "source", "review", "pack_id", "pack_version", "pack_sha256")
		if e != nil {
			return AdvisoryMap{}, ErrInvalidMap
		}
		var item Mapping
		for _, field := range []struct {
			name   string
			target *string
		}{
			{"id", &item.ID}, {"source", &item.Source}, {"review", &item.Review}, {"pack_id", &item.PackID}, {"pack_version", &item.PackVersion}, {"pack_sha256", &item.PackSHA256},
		} {
			value, e := stringField(m, field.name, true)
			if e != nil {
				return AdvisoryMap{}, ErrInvalidMap
			}
			*field.target = value
		}
		if !SupportedProvider(item.Source, item.Review) || ids[item.ID] || packs[item.PackID] || digests[item.PackSHA256] {
			return AdvisoryMap{}, ErrInvalidMap
		}
		ids[item.ID], packs[item.PackID], digests[item.PackSHA256] = true, true, true
		result.Mappings = append(result.Mappings, item)
	}
	sum := sha256.Sum256(data)
	result.SHA256 = hex.EncodeToString(sum[:])
	return result, nil
}

func validateMapSchema(instance any) error {
	mapSchemaOnce.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(mapSchemaBytes)))
		if err != nil {
			mapSchemaError = err
			return
		}
		c := jsonschema.NewCompiler()
		c.UseLoader(offlineLoader{})
		c.AssertFormat()
		const uri = "urn:caselantern:schema:advisory-map:v1alpha1"
		if err = c.AddResource(uri, doc); err != nil {
			mapSchemaError = err
			return
		}
		mapSchema, mapSchemaError = c.Compile(uri)
	})
	if mapSchemaError != nil {
		return mapSchemaError
	}
	return mapSchema.Validate(instance)
}

func (m AdvisoryMap) Bind(p Pack) (Binding, error) {
	var binding Binding
	matches := 0
	for _, entry := range m.Mappings {
		if entry.PackID == p.Definition.ID && entry.PackVersion == p.Definition.Version && entry.PackSHA256 == p.SHA256 && entry.Source == p.Definition.Source && entry.Review == p.Definition.Review {
			matches++
			binding = Binding{AdvisoryID: m.AdvisoryID, Revision: m.Revision, SHA256: m.SHA256, MappingID: entry.ID}
		}
	}
	if matches != 1 {
		return Binding{}, ErrInvalidMap
	}
	return binding, nil
}
