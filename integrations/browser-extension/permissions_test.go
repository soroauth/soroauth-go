// Package browserextension_test keeps the reference extension's manifest
// reviewed: every grant has a reason in permissions.json, no reason outlives
// its grant, and nothing is granted that the sources do not use.
package browserextension_test

import (
	"encoding/json"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// describes lists the manifest keys that grant nothing. Every other key,
// including one this test has never heard of, needs a reason.
var describes = map[string]bool{
	"manifest_version": true, "name": true, "version": true,
	"description": true, "minimum_chrome_version": true, "action": true,
}

func read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func manifest(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(read(t, "manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// grants flattens a manifest into one token per thing it asks for.
func grants(m map[string]any) []string {
	set := map[string]bool{}
	add := func(prefix string, value any) {
		if list, ok := value.([]any); ok {
			for _, item := range list {
				if s, ok := item.(string); ok {
					set[prefix+":"+s] = true
					continue
				}
				set[prefix] = true
			}
			return
		}
		set[prefix] = true
	}
	for key, value := range m {
		switch {
		case describes[key]:
		case key == "content_scripts" || key == "web_accessible_resources":
			blocks, ok := value.([]any)
			if !ok {
				set[key] = true
				continue
			}
			for _, block := range blocks {
				fields, ok := block.(map[string]any)
				if !ok {
					set[key] = true
					continue
				}
				for field, v := range fields {
					add(key+"."+field, v)
				}
			}
		default:
			add(key, value)
		}
	}
	out := make([]string, 0, len(set))
	for token := range set {
		out = append(out, token)
	}
	sort.Strings(out)
	return out
}

func unjustified(tokens []string, reasons map[string]string) (missing, stale []string) {
	for _, token := range tokens {
		if strings.TrimSpace(reasons[token]) == "" {
			missing = append(missing, token)
		}
	}
	for token := range reasons {
		if !slices.Contains(tokens, token) {
			stale = append(stale, token)
		}
	}
	sort.Strings(stale)
	return missing, stale
}

func reasons(t *testing.T) map[string]string {
	t.Helper()
	var r map[string]string
	if err := json.Unmarshal(read(t, "permissions.json"), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEveryGrantHasAReason(t *testing.T) {
	missing, stale := unjustified(grants(manifest(t)), reasons(t))
	for _, token := range missing {
		t.Errorf("manifest.json asks for %q with no reason in permissions.json", token)
	}
	for _, token := range stale {
		t.Errorf("permissions.json explains %q, which manifest.json no longer asks for", token)
	}
}

func TestAnAddedPermissionFails(t *testing.T) {
	for _, key := range []string{"permissions", "host_permissions", "optional_permissions", "externally_connectable"} {
		m := manifest(t)
		m[key] = []any{"tabs"}
		missing, _ := unjustified(grants(m), reasons(t))
		if want := []string{key + ":tabs"}; !reflect.DeepEqual(missing, want) {
			t.Errorf("adding %s: missing = %v, want %v", key, missing, want)
		}
	}
}

// An API permission is used only if the matching chrome.<name> API is called.
func TestNoUnusedAPIPermission(t *testing.T) {
	entries, err := os.ReadDir("src")
	if err != nil {
		t.Fatal(err)
	}
	var source strings.Builder
	for _, e := range entries {
		source.Write(read(t, path.Join("src", e.Name())))
	}
	m := manifest(t)
	for _, key := range []string{"permissions", "optional_permissions"} {
		list, _ := m[key].([]any)
		for _, p := range list {
			if name, _ := p.(string); !strings.Contains(source.String(), "chrome."+name+".") {
				t.Errorf("%s %q is requested but chrome.%s is never used", key, name, name)
			}
		}
	}
	for _, key := range []string{"host_permissions", "optional_host_permissions"} {
		if _, ok := m[key]; ok {
			t.Errorf("%s is requested, but the extension makes no cross-origin request", key)
		}
	}
}

var (
	staticImport = regexp.MustCompile(`(?m)^(?:import|export)\s+(type\s+)?(?:[^;"']*?\sfrom\s+)?["'](\.[^"']+)["']`)
	assetURL     = regexp.MustCompile(`new URL\("(\.[^"]+)", import\.meta\.url\)`)
)

// The page can load exactly the files injected.js reaches: one missing breaks
// the gate, one extra is exposed to the page for nothing.
func TestWebAccessibleResourcesAreExactlyWhatIsLoaded(t *testing.T) {
	loaded := map[string]bool{}
	var walk func(string)
	walk = func(file string) {
		if loaded[file] {
			return
		}
		loaded[file] = true
		var source string
		switch {
		case strings.HasPrefix(file, "src/"):
			source = string(read(t, file))
		case strings.HasSuffix(file, ".js") && file != "vendor/wasm_exec.js":
			// vendor/ is build output; read the TypeScript it is built from.
			ts := strings.TrimSuffix(path.Base(file), ".js") + ".ts"
			source = string(read(t, "../../wasm/ts/src/"+ts))
		}
		for _, m := range staticImport.FindAllStringSubmatch(source, -1) {
			if m[1] == "" {
				walk(path.Join(path.Dir(file), m[2]))
			}
		}
		for _, m := range assetURL.FindAllStringSubmatch(source, -1) {
			walk(path.Join(path.Dir(file), m[1]))
		}
	}
	walk("src/injected.js")

	var want, got []string
	for file := range loaded {
		want = append(want, "web_accessible_resources.resources:"+file)
	}
	for _, token := range grants(manifest(t)) {
		if strings.HasPrefix(token, "web_accessible_resources.resources:") {
			got = append(got, token)
		}
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("web_accessible_resources\n got: %v\nwant: %v", got, want)
	}
}
