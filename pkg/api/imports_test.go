// Copyright The Linux Foundation and each contributor to LFX.
// SPDX-License-Identifier: MIT

package api

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A consumer imports this package for the types and pkg/constants for the
// subject names, and must not inherit the service's dependencies: neither
// package imports anything outside the standard library.
func TestContractPackagesImportTheStandardLibraryOnly(t *testing.T) {
	for _, dir := range []string{".", "../constants"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}

		checked := 0
		for _, file := range files {
			// A test file's imports are not a consumer's.
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			checked++

			for _, spec := range parsed.Imports {
				path, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					t.Fatalf("%s: import %s: %v", file, spec.Path.Value, err)
				}
				// Only a path outside the standard library starts with a host name.
				if host, _, _ := strings.Cut(path, "/"); strings.Contains(host, ".") {
					t.Errorf("%s imports %s, which is not in the standard library", file, path)
				}
			}
		}
		if checked == 0 {
			t.Fatalf("no Go file found in %s", dir)
		}
	}
}
