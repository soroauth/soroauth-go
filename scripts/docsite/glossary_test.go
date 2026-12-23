package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckGlossary(t *testing.T) {
	const good = "# Glossary\n\n## Signing\n\nAn introduction. It is not an entry. It may be long.\n\n" +
		"**Nonce** — consumed by the host (CAP-46-11). See `a.b.c` and [x](x.md).\n"

	tests := []struct {
		name     string
		glossary string
		doc      string
		want     string // substring of the error; empty means no error
	}{
		{name: "defined term", glossary: good, doc: "Every nonce is used once."},
		{name: "missing term", glossary: good, doc: "Build the preimage.", want: `uses "Preimage", which has no entry`},
		{name: "plural use", glossary: good, doc: "Two strkeys.", want: `uses "Strkey", which has no entry`},
		{name: "too long", glossary: good + "Third sentence.\n", doc: "x", want: `entry "Nonce" is 3 sentences`},
		{name: "second paragraph", glossary: good + "\nMore about it.\n", doc: "x", want: "follows an entry but is not one"},
		{name: "missing CAP", glossary: "**Nonce** — a number.\n", doc: "x", want: `entry "Nonce" does not cite CAP-46-11`},
		{name: "defined twice", glossary: good + "\n**Nonce** — again (CAP-46-11).\n", doc: "x", want: "defined twice"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string]string{glossaryPath: tc.glossary, "docs/guide.md": tc.doc} {
				if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			err := checkGlossary(root, []string{glossaryPath, "docs/guide.md"})
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got error %v, want one containing %q", err, tc.want)
			}
		})
	}
}
