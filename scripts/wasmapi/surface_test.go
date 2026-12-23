// Package wasmapi_test guards the public TypeScript surface of @soroauth/wasm.
//
// The rule, stated in wasm/ts/README.md: an export is removed only after a
// published stable release has shipped it marked deprecated. Two checks
// enforce it. The committed wasm/ts/api-surface.json must list exactly what
// wasm/ts/src/index.ts exports, so a removal or addition shows in review. And
// every name the latest stable release tag exported must still be exported,
// unless that release's own surface file marked it deprecated.
//
// The second check needs the release tags. The release workflow has them and
// sets SOROAUTH_REQUIRE_RELEASE_BASELINE=1; a shallow checkout skips it.
package wasmapi_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const (
	indexPath   = "wasm/ts/src/index.ts"
	surfacePath = "wasm/ts/api-surface.json"
)

type deprecation struct {
	Since string `json:"since"`
	Use   string `json:"use"`
}

type entry struct {
	Kind       string       `json:"kind"`
	Deprecated *deprecation `json:"deprecated,omitempty"`
}

var (
	declaration = regexp.MustCompile(`(?m)^export (?:declare )?(?:abstract )?(?:async )?(function|class|const|let|interface|type|enum) (\w+)`)
	exportList  = regexp.MustCompile(`(?m)^export (type )?\{([^}]*)\}`)
	member      = regexp.MustCompile(`^  (\w+)\??(\(|:)`)
)

// sourceSurface reads the exported names out of index.ts. A form it cannot
// enumerate is an error rather than an empty result.
func sourceSurface(src string) (map[string]string, error) {
	if regexp.MustCompile(`(?m)^export (\*|default)`).MatchString(src) {
		return nil, fmt.Errorf("index.ts uses `export *` or `export default`, whose names this check cannot enumerate")
	}
	out := map[string]string{}
	for _, m := range declaration.FindAllStringSubmatch(src, -1) {
		out[m[2]] = m[1]
	}
	for _, m := range exportList.FindAllStringSubmatch(src, -1) {
		for _, name := range strings.Split(m[2], ",") {
			fields := strings.Fields(name)
			if len(fields) == 0 {
				continue
			}
			kind := "class"
			if m[1] != "" {
				kind = "type"
			}
			out[fields[len(fields)-1]] = kind
		}
	}
	// The members of the two interfaces a consumer programs against.
	for _, iface := range []string{"Soroauth", "LoadOptions"} {
		_, body, found := strings.Cut(src, "export interface "+iface+" {\n")
		if !found {
			continue
		}
		body, _, _ = strings.Cut(body, "\n}")
		for _, line := range strings.Split(body, "\n") {
			if m := member.FindStringSubmatch(line); m != nil {
				kind := "field"
				if m[2] == "(" {
					kind = "method"
				}
				out[iface+"."+m[1]] = kind
			}
		}
	}
	return out, nil
}

func parseSurface(data []byte) (map[string]entry, error) {
	var file struct {
		Exports map[string]entry `json:"exports"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", surfacePath, err)
	}
	return file.Exports, nil
}

// removedWithoutDeprecation lists baseline names that are gone from current
// and were not marked deprecated in the baseline.
func removedWithoutDeprecation(baseline map[string]entry, current map[string]string) []string {
	var bad []string
	for name, e := range baseline {
		if _, ok := current[name]; !ok && e.Deprecated == nil {
			bad = append(bad, name)
		}
	}
	sort.Strings(bad)
	return bad
}

func currentSource(t *testing.T) map[string]string {
	t.Helper()
	src, err := os.ReadFile("../../" + indexPath)
	if err != nil {
		t.Fatal(err)
	}
	names, err := sourceSurface(strings.ReplaceAll(string(src), "\r\n", "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func TestSurfaceFileMatchesSource(t *testing.T) {
	data, err := os.ReadFile("../../" + surfacePath)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := parseSurface(data)
	if err != nil {
		t.Fatal(err)
	}
	source := currentSource(t)
	for name := range source {
		if _, ok := listed[name]; !ok {
			t.Errorf("%s is exported but missing from %s", name, surfacePath)
		}
	}
	for name, e := range listed {
		if _, ok := source[name]; !ok {
			t.Errorf("%s is listed in %s but not exported; see the deprecation policy in wasm/ts/README.md", name, surfacePath)
		}
		if d := e.Deprecated; d != nil && (d.Since == "" || d.Use == "") {
			t.Errorf("%s: a deprecation needs both \"since\" and \"use\"", name)
		}
	}
}

func git(args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = "../.."
	out, err := cmd.Output()
	return string(out), err
}

// latestStableRelease returns the newest vX.Y.Z tag before HEAD. The tag being
// released points at HEAD and is excluded.
func latestStableRelease() string {
	all, err := git("tag", "--merged", "HEAD", "--list", "v*", "--sort=-v:refname")
	if err != nil {
		return ""
	}
	head, _ := git("tag", "--points-at", "HEAD")
	atHead := map[string]bool{}
	for _, tag := range strings.Fields(head) {
		atHead[tag] = true
	}
	for _, tag := range strings.Fields(all) {
		if !atHead[tag] && !strings.Contains(tag, "-") {
			return tag
		}
	}
	return ""
}

func TestNoExportRemovedWithoutADeprecationRelease(t *testing.T) {
	required := os.Getenv("SOROAUTH_REQUIRE_RELEASE_BASELINE") == "1"
	tag := latestStableRelease()
	if tag == "" {
		if required {
			t.Fatal("no earlier stable release tag is reachable; the checkout needs full history and tags")
		}
		t.Skip("no release tags in this checkout")
	}

	var baseline map[string]entry
	if data, err := git("show", tag+":"+surfacePath); err == nil {
		if baseline, err = parseSurface([]byte(data)); err != nil {
			t.Fatal(err)
		}
	} else {
		// Releases from before the surface file: nothing was deprecated in them.
		src, err := git("show", tag+":"+indexPath)
		if err != nil {
			t.Skipf("%s predates the TypeScript wrapper", tag)
		}
		names, err := sourceSurface(src)
		if err != nil {
			t.Fatal(err)
		}
		baseline = map[string]entry{}
		for name, kind := range names {
			baseline[name] = entry{Kind: kind}
		}
	}

	for _, name := range removedWithoutDeprecation(baseline, currentSource(t)) {
		t.Errorf("%s was exported by %s and is gone, but %s did not mark it deprecated", name, tag, tag)
	}
}

func TestRemovalRule(t *testing.T) {
	baseline := map[string]entry{
		"kept":       {Kind: "function"},
		"deprecated": {Kind: "function", Deprecated: &deprecation{Since: "0.2.0", Use: "kept"}},
		"abrupt":     {Kind: "function"},
	}
	got := removedWithoutDeprecation(baseline, map[string]string{"kept": "function", "added": "function"})
	if len(got) != 1 || got[0] != "abrupt" {
		t.Fatalf("removed without deprecation = %v, want [abrupt]", got)
	}
}

func TestSourceSurfaceForms(t *testing.T) {
	got, err := sourceSurface("export { A } from \"./a.js\";\nexport type {\n  B,\n  C as D,\n} from \"./b.js\";\n" +
		"export async function e() {}\nexport interface Soroauth {\n  f(\n    x: string,\n  ): void;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"A", "B", "D", "e", "Soroauth", "Soroauth.f"} {
		if _, ok := got[name]; !ok {
			t.Errorf("%s not found in %v", name, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("got %v, want exactly six names", got)
	}
	if _, err := sourceSurface("export * from \"./a.js\";\n"); err == nil {
		t.Error("export * was accepted")
	}
}
