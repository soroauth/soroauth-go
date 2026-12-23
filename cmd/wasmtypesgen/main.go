// Command wasmtypesgen generates the raw TypeScript response interfaces from
// the Go structs shared by the js/wasm and WASI bindings.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
)

const (
	beginMarker = "// BEGIN GENERATED GO RESPONSE TYPES"
	endMarker   = "// END GENERATED GO RESPONSE TYPES"
)

func main() {
	check := flag.Bool("check", false, "fail if the generated TypeScript response types are stale")
	flag.Parse()

	root, err := findRoot()
	if err != nil {
		fatal(err)
	}
	source := filepath.Join(root, "internal", "wasmcore", "responses.go")
	target := filepath.Join(root, "wasm", "ts", "src", "types.ts")

	generated, err := generate(source)
	if err != nil {
		fatal(err)
	}
	existing, err := os.ReadFile(target)
	if err != nil {
		fatal(fmt.Errorf("reading %s: %w", target, err))
	}
	updated, err := replaceBlock(existing, generated)
	if err != nil {
		fatal(err)
	}
	if *check {
		if !bytes.Equal(existing, updated) {
			fatal(fmt.Errorf("%s is stale; run `go run ./cmd/wasmtypesgen` from the repository root", target))
		}
		return
	}
	if err := os.WriteFile(target, updated, 0o644); err != nil {
		fatal(fmt.Errorf("writing %s: %w", target, err))
	}
}

func generate(source string) ([]byte, error) {
	file, err := parser.ParseFile(token.NewFileSet(), source, nil, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parsing Go response types: %w", err)
	}

	types := make(map[string]*ast.TypeSpec)
	docs := make(map[string]*ast.CommentGroup)
	var names []string
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			name := typeSpec.Name.Name
			if name != "RawEnvelope" && !strings.HasPrefix(name, "Raw") {
				continue
			}
			if _, ok := typeSpec.Type.(*ast.StructType); !ok {
				return nil, fmt.Errorf("%s must be a struct", name)
			}
			types[name] = typeSpec
			docs[name] = typeSpec.Doc
			if docs[name] == nil {
				docs[name] = gen.Doc
			}
			names = append(names, name)
		}
	}
	if _, ok := types["RawEnvelope"]; !ok {
		return nil, fmt.Errorf("Go response types do not define RawEnvelope")
	}

	var out strings.Builder
	out.WriteString(beginMarker + "\n")
	out.WriteString("/** Generated from the JSON-tagged response structs in internal/wasmcore/responses.go. */\n")
	for _, name := range names {
		typeSpec := types[name]
		structType := typeSpec.Type.(*ast.StructType)
		var fields []string
		var embedded string
		for _, field := range structType.Fields.List {
			if len(field.Names) == 0 {
				ident, ok := field.Type.(*ast.Ident)
				if !ok || ident.Name != "RawEnvelope" || name == "RawEnvelope" {
					return nil, fmt.Errorf("%s has unsupported embedded response field", name)
				}
				embedded = ident.Name
				continue
			}
			if len(field.Names) != 1 || field.Tag == nil {
				return nil, fmt.Errorf("%s has a field without one name and a JSON tag", name)
			}
			rawTag, err := strconv.Unquote(field.Tag.Value)
			if err != nil {
				return nil, fmt.Errorf("%s.%s has invalid struct tag: %w", name, field.Names[0].Name, err)
			}
			jsonName, options, found := strings.Cut(reflect.StructTag(rawTag).Get("json"), ",")
			if jsonName == "" || jsonName == "-" {
				return nil, fmt.Errorf("%s.%s has no usable JSON field name", name, field.Names[0].Name)
			}
			typeName, err := tsType(field.Type)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", name, field.Names[0].Name, err)
			}
			optional := false
			if found {
				for _, option := range strings.Split(options, ",") {
					if option == "omitempty" {
						optional = true
						break
					}
				}
			}
			fields = append(fields, fmt.Sprintf("  readonly %s%s: %s;", jsonName, optionalSuffix(optional), typeName))
		}

		out.WriteString("\n")
		if docs[name] != nil {
			out.WriteString(commentBlock(docs[name]))
		}
		out.WriteString("export interface " + name)
		if embedded != "" {
			out.WriteString(" extends " + embedded)
		}
		out.WriteString(" {\n")
		for _, field := range fields {
			out.WriteString(field + "\n")
		}
		out.WriteString("}\n")
	}
	out.WriteString(endMarker + "\n")
	return []byte(out.String()), nil
}

func optionalSuffix(optional bool) string {
	if optional {
		return "?"
	}
	return ""
}

func tsType(expr ast.Expr) (string, error) {
	switch typed := expr.(type) {
	case *ast.Ident:
		switch typed.Name {
		case "bool":
			return "boolean", nil
		case "string":
			return "string", nil
		case "int", "int32", "int64", "uint", "uint32", "uint64":
			return "number", nil
		default:
			return "", fmt.Errorf("unsupported Go response field type %q", typed.Name)
		}
	case *ast.StarExpr:
		return tsType(typed.X)
	default:
		return "", fmt.Errorf("unsupported Go response field type %T", expr)
	}
}

func commentBlock(comment *ast.CommentGroup) string {
	var out strings.Builder
	out.WriteString("/**\n")
	for _, line := range strings.Split(strings.TrimSuffix(comment.Text(), "\n"), "\n") {
		if line == "" {
			out.WriteString(" *\n")
		} else {
			out.WriteString(" * " + line + "\n")
		}
	}
	out.WriteString(" */\n")
	return out.String()
}

func replaceBlock(existing, generated []byte) ([]byte, error) {
	text := string(existing)
	start := strings.Index(text, beginMarker)
	end := strings.Index(text, endMarker)
	if start < 0 || end < 0 || end < start {
		return nil, fmt.Errorf("TypeScript response type markers are missing or out of order")
	}
	end += len(endMarker)
	if end < len(text) && text[end] == '\n' {
		end++
	}
	return []byte(text[:start] + string(generated) + text[end:]), nil
}

func findRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("finding repository root: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("cannot find repository root containing go.mod")
		}
		dir = parent
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "wasmtypesgen:", err)
	os.Exit(1)
}
