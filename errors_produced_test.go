package soroauth

import (
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Issue #785: every exported sentinel error must be produced by at least one
// test, observed at run time rather than inferred from a mention.
//
// How it is observed. The tests of this package assert sentinels with
// sentinelIs instead of errors.Is. sentinelIs is errors.Is, plus a record of
// every target it matched. After the whole suite has run, TestMain compares
// those records with the sentinel list it derives from the package's own
// source (every exported Err* var initialised with errors.New in a non-test
// file), so a sentinel added without a test that provokes it fails the build
// with no list to update by hand.
//
// A record is made only when errors.Is reports true, so a negative assertion
// (want errors.Is to be false) proves nothing and counts for nothing. Matching
// is by the sentinel's identity: the recorded value is the target itself, and
// the derived list is resolved to values through the same messages the
// distinctness meta-test already pins as unique.
//
// The check only runs on a full, passing run of the package: a -run or -skip
// filter, or a failing test, would report sentinels as unproduced that a full
// run produces, and a gate that misfires on a filtered run gets ignored.

var produced = struct {
	sync.Mutex
	messages map[string]bool
}{messages: map[string]bool{}}

// sentinelIs is errors.Is, and records target as produced when it matches.
func sentinelIs(err, target error) bool {
	if !errors.Is(err, target) {
		return false
	}
	if target != nil {
		produced.Lock()
		produced.messages[target.Error()] = true
		produced.Unlock()
	}
	return true
}

func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 && fullRun() {
		if missing := unproducedSentinels(); len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "FAIL: these exported sentinels were produced by no test in this run: %s\n"+
				"Each needs a test that provokes it through the public API and asserts it with sentinelIs.\n"+
				"If no code path produces it any more, delete it.\n", strings.Join(missing, ", "))
			code = 1
		}
	}
	os.Exit(code)
}

// fullRun reports whether every test of the package ran, so that an
// unproduced sentinel means a missing test and not a filtered one.
func fullRun() bool {
	for _, name := range []string{"test.run", "test.skip"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return false
		}
	}
	return true
}

func unproducedSentinels() []string {
	declared, err := declaredSentinels(".")
	if err != nil {
		return []string{"(could not derive the sentinel list: " + err.Error() + ")"}
	}
	if len(declared) == 0 {
		return []string{"(derived no sentinels from the package source; the parser is wrong and the check would pass vacuously)"}
	}
	produced.Lock()
	defer produced.Unlock()
	var missing []string
	for name, message := range declared {
		if !produced.messages[message] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

// declaredSentinels maps every exported Err* var declared with errors.New in
// the package's non-test source to its message.
func declaredSentinels(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, dir+"/"+name, nil, 0)
		if err != nil {
			return nil, err
		}
		if file.Name.Name != "soroauth" {
			continue
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Values) != len(vs.Names) {
					continue
				}
				for i, id := range vs.Names {
					if !id.IsExported() || !strings.HasPrefix(id.Name, "Err") {
						continue
					}
					message, ok := errorsNewMessage(vs.Values[i])
					if !ok {
						continue
					}
					out[id.Name] = message
				}
			}
		}
	}
	return out, nil
}

func errorsNewMessage(expr ast.Expr) (string, bool) {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return "", false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "New" {
		return "", false
	}
	if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "errors" {
		return "", false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	message, err := strconv.Unquote(lit.Value)
	return message, err == nil
}

// TestDeclaredSentinelsCoverEveryExportedErr guards the derivation itself: a
// sentinel the parser fails to see would never be checked.
func TestDeclaredSentinelsCoverEveryExportedErr(t *testing.T) {
	declared, err := declaredSentinels(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ErrMissingSigner", "ErrWrongNetwork", "ErrDelegateDepthLimit"} {
		if _, ok := declared[name]; !ok {
			t.Errorf("declaredSentinels missed %s", name)
		}
	}
}

func TestSentinelIsRecordsOnlyMatches(t *testing.T) {
	target := errors.New("sentinelIs self-test target")
	if sentinelIs(errors.New("other"), target) {
		t.Fatal("unrelated error matched")
	}
	produced.Lock()
	recorded := produced.messages[target.Error()]
	produced.Unlock()
	if recorded {
		t.Fatal("a non-match was recorded as produced")
	}
	if !sentinelIs(fmt.Errorf("wrapped: %w", target), target) {
		t.Fatal("wrapped target did not match")
	}
	produced.Lock()
	recorded = produced.messages[target.Error()]
	produced.Unlock()
	if !recorded {
		t.Fatal("a match was not recorded")
	}
}
