package soroauth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var pureAPINames = regexp.MustCompile(`[A-Z][A-Za-z0-9_]*`)

func TestDocumentedPureAPIsDoNotTakeContext(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}

	functions := make(map[string]*ast.FuncDecl)
	var packageDocs string
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".go") || strings.HasSuffix(file.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(".", file.Name()), nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parsing %s: %v", file.Name(), err)
		}
		if file.Name() == "doc.go" && parsed.Doc != nil {
			packageDocs = parsed.Doc.Text()
		}
		for _, declaration := range parsed.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if ok && fn.Recv == nil && fn.Name.IsExported() {
				functions[fn.Name.Name] = fn
			}
		}
	}

	const marker = "Pure APIs:"
	start := strings.Index(packageDocs, marker)
	if start < 0 {
		t.Fatalf("doc.go does not list its pure APIs")
	}
	end := strings.Index(packageDocs[start:], "\n\n")
	if end < 0 {
		end = len(packageDocs) - start
	}
	list := packageDocs[start+len(marker) : start+end]
	names := pureAPINames.FindAllString(list, -1)
	if len(names) == 0 {
		t.Fatal("doc.go's pure API list is empty")
	}

	for _, name := range names {
		fn, ok := functions[name]
		if !ok {
			t.Errorf("doc.go lists %q as pure, but no exported top-level function with that name exists", name)
			continue
		}
		if fn.Type.Params == nil {
			continue
		}
		for _, parameter := range fn.Type.Params.List {
			if isContextContext(parameter.Type) {
				t.Errorf("doc.go lists %s as pure, but it accepts context.Context", name)
			}
		}
	}
}
