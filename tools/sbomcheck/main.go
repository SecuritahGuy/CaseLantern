// Command sbomcheck validates SPDX JSON documents against the SPDX 2.3 schema offline.
package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed spdx-2.3.schema.json
var schema []byte

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sbomcheck FILE...")
		os.Exit(2)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		panic(err)
	}
	c := jsonschema.NewCompiler()
	if err = c.AddResource("urn:spdx:2.3", doc); err != nil {
		panic(err)
	}
	s, err := c.Compile("urn:spdx:2.3")
	if err != nil {
		panic(err)
	}
	for _, p := range os.Args[1:] {
		b, e := os.ReadFile(p)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		d, e := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if e == nil {
			e = s.Validate(d)
		}
		if e != nil {
			fmt.Fprintf(os.Stderr, "invalid SPDX document %s: %v\n", p, e)
			os.Exit(1)
		}
	}
}
