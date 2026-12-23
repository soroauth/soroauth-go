package soroauth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// documentedSignerTypes maps every concrete type in this repository that
// implements Signer to the name used for it in docs/signers.md's
// "Trust boundaries" table. Adding a Signer implementation without a row here
// and in the documentation fails TestEverySignerHasATrustBoundaryRow.
var documentedSignerTypes = map[string]string{
	"ed25519Signer":                   "NewEd25519Signer",
	"accountMultiSigner":              "NewAccountMultiSigner",
	"passkeyCallbackSigner":           "NewPasskeySigner",
	"passkeyAssertionSigner":          "NewPasskeySignerFromAssertion",
	"FuncSigner":                      "SignerFunc",
	"thresholdSignerImpl":             "NewThresholdSigner",
	"ThresholdPartySigner":            "NewThresholdPartySigner",
	"retriedSigner":                   "WithRetry",
	"LedgerSigner":                    "NewLedgerSigner",
	"VaultSigner":                     "NewVaultSigner",
	"remote.Signer":                   "remote.NewSigner",
	"adapters/awskms.signer":          "adapters/awskms.NewSigner",
	"adapters/gcpkms.signer":          "adapters/gcpkms.NewSigner",
	"adapters/walletsdk.walletSigner": "adapters/walletsdk.NewSigner",
}

// discoverSignerTypes parses every non-test Go file in the repository and
// returns the qualified names of concrete types that define both Address() and
// Sign(...), i.e. implement soroauth.Signer.
func discoverSignerTypes(t *testing.T) []string {
	t.Helper()

	const (
		hasAddress = 1
		hasSign    = 2
	)
	methods := make(map[string]int)
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "testdata", "docs":
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) == 0 {
				continue
			}
			recv := boundaryReceiverName(fn.Recv.List[0].Type)
			if recv == "" {
				continue
			}
			key := recv
			if dir != "." {
				key = dir + "." + recv
			}
			switch fn.Name.Name {
			case "Address":
				methods[key] |= hasAddress
			case "Sign":
				methods[key] |= hasSign
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking repository for Signer types: %v", err)
	}

	var types []string
	for key, mask := range methods {
		if mask == hasAddress|hasSign {
			types = append(types, key)
		}
	}
	sort.Strings(types)
	if len(types) == 0 {
		t.Fatal("found no Signer implementations; the AST scan is broken")
	}
	return types
}

func boundaryReceiverName(expr ast.Expr) string {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	case *ast.IndexListExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

func TestEverySignerHasATrustBoundaryRow(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("docs", "signers.md"))
	if err != nil {
		t.Fatalf("reading docs/signers.md: %v", err)
	}
	docText := string(doc)

	for _, typ := range discoverSignerTypes(t) {
		label, ok := documentedSignerTypes[typ]
		if !ok {
			t.Errorf("new Signer implementation %q has no trust-boundary entry; add it to docs/signers.md's \"Trust boundaries\" table and documentedSignerTypes", typ)
			continue
		}
		if !strings.Contains(docText, "`"+label+"`") {
			t.Errorf("Signer %q is documented as %q, but docs/signers.md has no trust-boundary row naming `%s`", typ, label, label)
		}
	}
}

func TestThreatModelLinksToTheTrustBoundaryTable(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("docs", "threat-model.md"))
	if err != nil {
		t.Fatalf("reading docs/threat-model.md: %v", err)
	}
	text := string(doc)
	if !strings.Contains(text, "signers.md#trust-boundaries") {
		t.Error("docs/threat-model.md does not link to the trust-boundary table in docs/signers.md")
	}
	if strings.Contains(text, "| Shipped signer |") {
		t.Error("docs/threat-model.md restates the per-signer table instead of linking to it")
	}
}
