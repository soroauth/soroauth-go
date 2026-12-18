// Command gen-pkgmap generates the package-map section of ARCHITECTURE.md from
// the repository's actual package list, so a new package cannot be missing from
// the map without failing the drift check.
//
// The generated section is delimited by HTML comments:
//
//	<!-- BEGIN GENERATED PACKAGE MAP -->
//	...
//	<!-- END GENERATED PACKAGE MAP -->
//
// Everything outside those markers is left unchanged.
//
// Each package must have a one-line Go package doc comment (the first sentence
// of the package-level comment in doc.go or the first .go file). A package with
// no doc comment fails the check so the map cannot silently lose descriptions.
//
// Usage — generate and write in place:
//
//	go run ./scripts/gen-pkgmap ARCHITECTURE.md
//
// Usage — drift check (exits 1 if the file would change):
//
//	go run ./scripts/gen-pkgmap --check ARCHITECTURE.md
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/doc"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"sort"
	"strings"
)

func main() {
	check := flag.Bool("check", false, "exit 1 if ARCHITECTURE.md would change")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: gen-pkgmap [--check] ARCHITECTURE.md\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	archPath := flag.Arg(0)

	pkgs, err := listPackages()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-pkgmap: list packages: %v\n", err)
		os.Exit(1)
	}

	rows, err := buildRows(pkgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-pkgmap: %v\n", err)
		os.Exit(1)
	}

	generated := renderTable(rows)

	orig, err := os.ReadFile(archPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-pkgmap: read %s: %v\n", archPath, err)
		os.Exit(1)
	}

	updated, err := replaceSection(orig, generated)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-pkgmap: %v\n", err)
		os.Exit(1)
	}

	if *check {
		if !bytes.Equal(orig, updated) {
			fmt.Fprintf(os.Stderr, "gen-pkgmap: ARCHITECTURE.md package map is out of date\n")
			fmt.Fprintf(os.Stderr, "  run: go run ./scripts/gen-pkgmap ARCHITECTURE.md\n")
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "gen-pkgmap: package map is up to date")
		return
	}

	if err := os.WriteFile(archPath, updated, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "gen-pkgmap: write %s: %v\n", archPath, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "gen-pkgmap: wrote %s\n", archPath)
}

// pkgInfo is the subset of `go list -json` output we need.
type pkgInfo struct {
	ImportPath string
	Dir        string
	Name       string
	Doc        string
}

func listPackages() ([]pkgInfo, error) {
	cmd := exec.Command("go", "list", "-json", "./...")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}

	var pkgs []pkgInfo
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var p pkgInfo
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		// Skip node_modules and testdata directories.
		if strings.Contains(p.Dir, "node_modules") || strings.Contains(p.Dir, "testdata") {
			continue
		}
		pkgs = append(pkgs, p)
	}
	sort.Slice(pkgs, func(i, j int) bool {
		return pkgs[i].ImportPath < pkgs[j].ImportPath
	})
	return pkgs, nil
}

// row is one line in the generated table.
type row struct {
	importPath string
	doc        string
}

func buildRows(pkgs []pkgInfo) ([]row, error) {
	var rows []row
	var missing []string

	for _, p := range pkgs {
		d := strings.TrimSpace(p.Doc)
		if d == "" {
			// Try to read the doc comment directly from the source as a fallback,
			// since `go list -json` truncates long docs.
			d = readPackageDoc(p.Dir, p.Name)
		}
		if d == "" {
			missing = append(missing, p.ImportPath)
			continue
		}
		// Keep only the first sentence.
		if i := strings.Index(d, ". "); i >= 0 {
			d = d[:i+1]
		}
		rows = append(rows, row{importPath: p.ImportPath, doc: d})
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("packages missing doc comments (add a package-level comment):\n  %s",
			strings.Join(missing, "\n  "))
	}
	return rows, nil
}

// readPackageDoc parses the .go files in dir and returns the package doc comment.
func readPackageDoc(dir, pkgName string) string {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, nil, parser.ParseComments)
	if err != nil {
		return ""
	}
	p, ok := pkgs[pkgName]
	if !ok {
		// Try without _test suffix.
		p, ok = pkgs[strings.TrimSuffix(pkgName, "_test")]
		if !ok {
			return ""
		}
	}
	d := doc.New(p, dir, 0)
	return strings.TrimSpace(d.Doc)
}

const (
	beginMarker = "<!-- BEGIN GENERATED PACKAGE MAP -->"
	endMarker   = "<!-- END GENERATED PACKAGE MAP -->"
)

func renderTable(rows []row) string {
	var b strings.Builder
	b.WriteString(beginMarker)
	b.WriteString("\n\n")
	b.WriteString("| Package | Purpose |\n")
	b.WriteString("| ------- | ------- |\n")
	for _, r := range rows {
		// Strip module prefix for display.
		display := r.importPath
		if idx := strings.Index(display, "/soroauth-go/"); idx >= 0 {
			display = display[idx+len("/soroauth-go/"):]
		} else if strings.HasSuffix(display, "/soroauth-go") {
			display = "."
		}
		fmt.Fprintf(&b, "| `%s` | %s |\n", display, r.doc)
	}
	b.WriteString("\n")
	b.WriteString(endMarker)
	return b.String()
}

func replaceSection(orig []byte, generated string) ([]byte, error) {
	content := string(orig)

	begin := strings.Index(content, beginMarker)
	end := strings.Index(content, endMarker)

	if begin == -1 || end == -1 {
		return nil, fmt.Errorf("markers not found in file; add %q and %q around the package map section",
			beginMarker, endMarker)
	}
	if begin > end {
		return nil, fmt.Errorf("begin marker appears after end marker")
	}

	before := content[:begin]
	after := content[end+len(endMarker):]
	updated := before + generated + after
	return []byte(updated), nil
}

