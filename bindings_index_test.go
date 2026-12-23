package soroauth

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// bindingsIndexPath is the one page that states, for every language binding,
// how it is installed today and which platforms it runs on.
const bindingsIndexPath = "docs/bindings.md"

// bindingsIndexHeading matches a "## <name>" section heading in the index.
var bindingsIndexHeading = regexp.MustCompile(`(?m)^## ([A-Za-z0-9_-]+)\s*$`)

func TestBindingsIndexListsEveryBinding(t *testing.T) {
	docsPath := filepath.Join("docs", "bindings.md")
	contentBytes, err := os.ReadFile(docsPath)
	if err != nil {
		// If docs/bindings.md does not exist yet, fail immediately
		t.Fatalf("failed to read %s: %v", docsPath, err)
	}
	content := string(contentBytes)

	bindingsDir := "bindings"
	entries, err := os.ReadDir(bindingsDir)
	if err != nil {
		// If bindings/ does not exist or cannot be read, fail
		t.Fatalf("failed to read %s: %v", bindingsDir, err)
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		sectionHeader := "## " + name
		if !strings.Contains(content, sectionHeader) {
			t.Errorf("%s has no \"%s\" section documenting the binding", docsPath, sectionHeader)
		}
	}
}
