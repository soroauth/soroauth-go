package soroauth

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// bindingsIndexPath is the one page that states, for every language binding,
// how it is installed today and which platforms it runs on.
const bindingsIndexPath = "docs/bindings.md"

// bindingsIndexHeading matches a "## <name>" section heading in the index.
var bindingsIndexHeading = regexp.MustCompile(`(?m)^## ([A-Za-z0-9_-]+)\s*$`)

// TestBindingsIndexListsEveryBinding keeps docs/bindings.md complete: every
// directory under bindings/, plus the wasm build, must have its own section
// stating its install method or that it must be built from source. A new
// binding directory without an entry fails here rather than leaving readers to
// discover its install status from its README.
func TestBindingsIndexListsEveryBinding(t *testing.T) {
	page, err := os.ReadFile(filepath.FromSlash(bindingsIndexPath))
	if err != nil {
		t.Fatalf("reading %s: %v", bindingsIndexPath, err)
	}

	sections := map[string]bool{}
	for _, m := range bindingsIndexHeading.FindAllStringSubmatch(string(page), -1) {
		sections[m[1]] = true
	}

	entries, err := os.ReadDir("bindings")
	if err != nil {
		t.Fatalf("reading bindings/: %v", err)
	}
	want := []string{"wasm"}
	for _, e := range entries {
		if e.IsDir() {
			want = append(want, e.Name())
		}
	}
	if len(want) < 2 {
		t.Fatalf("found no directories under bindings/; the test is not looking where the bindings live")
	}

	for _, name := range want {
		t.Run(name, func(t *testing.T) {
			if !sections[name] {
				t.Errorf("%s has no \"## %s\" section: add the binding's install method "+
					"(or \"build from source\") and its supported platforms", bindingsIndexPath, name)
			}
		})
	}
}
