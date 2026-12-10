// SPDX-License-Identifier: Apache-2.0

package dataplane_test

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestProductionImports keeps the dataplane's production code free of the
// config package and the concrete detector: it depends on the model contract
// and owns its own block-response type. Test files are exempt (black-box
// tests may use the real config and the real detector).
func TestProductionImports(t *testing.T) {
	forbidden := []string{
		"protocolward.ai/ward/internal/config",
		"protocolward.ai/ward/pkg/detect",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	fset := token.NewFileSet()
	parsed := 0
	sawDataplane := false
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed++
		if name == "dataplane.go" {
			sawDataplane = true
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: bad import path %s: %v", name, imp.Path.Value, err)
			}
			for _, bad := range forbidden {
				if path == bad {
					t.Errorf("%s imports %s; the dataplane must not depend on it (see the contract in pkg/model and the types in this package)", name, path)
				}
			}
		}
	}
	if parsed == 0 {
		t.Fatal("parsed no production files; the guard would pass vacuously")
	}
	if !sawDataplane {
		t.Fatal("dataplane.go was not among the parsed files; the guard would pass vacuously")
	}
}
