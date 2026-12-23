package doccheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SkipViolation names one t.Skip or t.Skipf call site that carries no
// reason argument. CAP-less rule, but the same enforcement shape as
// Violation: a skip is how a test stops testing without anyone noticing, so
// an unexplained skip must be impossible to add silently (see #798).
type SkipViolation struct {
	// Position is the file and line of the call, in the same shape `go
	// vet` and the compiler use.
	Position string
	// Call is "Skip" or "Skipf".
	Call string
}

// String renders a skip violation as a single line a contributor can jump
// to directly.
func (v SkipViolation) String() string {
	return fmt.Sprintf("%s: t.%s called with no reason argument", v.Position, v.Call)
}

// SkipSite is one first-party t.Skip/t.Skipf call site, reason or not, used
// to total the module's skip count.
type SkipSite struct {
	Position  string
	Call      string
	HasReason bool
}

// WalkSkips walks every first-party _test.go file under dir, the same
// module-boundary and skipDirNames rules Root uses for doc comments, and
// reports every call to Skip or Skipf on a value named "t" (the
// conventional *testing.T / *testing.B receiver name used throughout this
// repository).
//
// It does not attempt full type-checking: a syntactic match on the selector
// name "t" is deliberate, matching the style of the rest of this package,
// and is accurate because the repository's own CONTRIBUTING.md and style
// consistently name the test handle "t".
func WalkSkips(dir string) ([]SkipSite, error) {
	var sites []SkipSite

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		if path != dir && (skipDirNames[base] || strings.HasPrefix(base, ".")) {
			return filepath.SkipDir
		}
		if path != dir {
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
				return filepath.SkipDir
			}
		}

		found, walkErr := skipsInDir(path, dir)
		if walkErr != nil {
			return walkErr
		}
		sites = append(sites, found...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("doccheck: walking %s for skips: %w", dir, err)
	}

	sort.Slice(sites, func(i, j int) bool { return sites[i].Position < sites[j].Position })
	return sites, nil
}

// skipsInDir inspects every _test.go file directly in dir (no recursion;
// the caller's WalkDir handles that) for Skip/Skipf call sites.
func skipsInDir(dir, root string) ([]SkipSite, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("doccheck: reading %s: %w", dir, err)
	}

	fset := token.NewFileSet()
	var sites []SkipSite
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil, fmt.Errorf("doccheck: parsing %s: %w", path, err)
		}

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || ident.Name != "t" {
				return true
			}
			if sel.Sel.Name != "Skip" && sel.Sel.Name != "Skipf" {
				return true
			}
			pos := fset.Position(call.Pos())
			rel, relErr := filepath.Rel(root, pos.Filename)
			if relErr != nil {
				rel = pos.Filename
			}
			sites = append(sites, SkipSite{
				Position:  fmt.Sprintf("%s:%d", rel, pos.Line),
				Call:      sel.Sel.Name,
				HasReason: len(call.Args) > 0,
			})
			return true
		})
	}
	return sites, nil
}
