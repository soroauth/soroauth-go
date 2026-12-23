package doccheck

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type dependabotConfig struct {
	Version int              `yaml:"version"`
	Updates []dependabotItem `yaml:"updates"`
}

type dependabotItem struct {
	Ecosystem string                     `yaml:"package-ecosystem"`
	Directory string                     `yaml:"directory"`
	Groups    map[string]dependabotGroup `yaml:"groups"`
	Ignore    []dependabotIgnore         `yaml:"ignore"`
}

type dependabotGroup struct {
	Patterns    []string `yaml:"patterns"`
	UpdateTypes []string `yaml:"update-types"`
	AppliesTo   string   `yaml:"applies-to"`
}

type dependabotIgnore struct {
	DependencyName string `yaml:"dependency-name"`
}

func loadDependabotConfig(t *testing.T) dependabotConfig {
	t.Helper()
	path := filepath.Join("..", "..", ".github", "dependabot.yml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read dependabot config: %v", err)
	}
	var cfg dependabotConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse dependabot config: %v", err)
	}
	if cfg.Version != 2 {
		t.Fatalf("dependabot config version = %d, want 2", cfg.Version)
	}
	if len(cfg.Updates) == 0 {
		t.Fatal("dependabot config has no updates")
	}
	return cfg
}

func validateDependabotGroups(cfg dependabotConfig) error {
	for _, update := range cfg.Updates {
		name := update.Ecosystem + ":" + update.Directory
		if len(update.Groups) == 0 {
			return fmt.Errorf("%s has no groups; routine updates must be grouped per ecosystem", name)
		}
		for groupName, group := range update.Groups {
			where := name + "/" + groupName
			if group.AppliesTo != "version-updates" {
				return fmt.Errorf("%s has applies-to %q; groups must never include security updates", where, group.AppliesTo)
			}
			if len(group.Patterns) == 0 {
				return fmt.Errorf("%s has no patterns", where)
			}
			all := false
			for _, pattern := range group.Patterns {
				if pattern == "*" {
					all = true
				}
			}
			if all {
				got := append([]string(nil), group.UpdateTypes...)
				sort.Strings(got)
				if strings.Join(got, ",") != "minor,patch" {
					return fmt.Errorf("%s groups all versions with update-types %v; routine groups must contain only minor and patch", where, group.UpdateTypes)
				}
			}
		}
	}
	return nil
}

func TestDependabotGroupsRoutineUpdatesAndLeavesSecurityUngrouped(t *testing.T) {
	cfg := loadDependabotConfig(t)
	if err := validateDependabotGroups(cfg); err != nil {
		t.Fatal(err)
	}

	var foundCodeQL bool
	for _, update := range cfg.Updates {
		if update.Ecosystem != "github-actions" {
			continue
		}
		group, ok := update.Groups["codeql-action"]
		if !ok {
			t.Fatal("github-actions config is missing the codeql-action group")
		}
		if len(group.Patterns) != 1 || group.Patterns[0] != "github/codeql-action*" {
			t.Fatalf("codeql-action patterns = %v, want [github/codeql-action*]", group.Patterns)
		}
		foundCodeQL = true
	}
	if !foundCodeQL {
		t.Fatal("no github-actions update config found")
	}
}

func TestDependabotGroupValidationRejectsUnsafeGroups(t *testing.T) {
	tests := []struct {
		name   string
		update dependabotItem
	}{
		{
			name:   "no group",
			update: dependabotItem{Ecosystem: "gomod", Directory: "/"},
		},
		{
			name: "security updates grouped",
			update: dependabotItem{
				Ecosystem: "gomod",
				Directory: "/",
				Groups: map[string]dependabotGroup{
					"go": {Patterns: []string{"*"}, UpdateTypes: []string{"minor", "patch"}, AppliesTo: "security-updates"},
				},
			},
		},
		{
			name: "both update kinds grouped",
			update: dependabotItem{
				Ecosystem: "npm",
				Directory: "/",
				Groups: map[string]dependabotGroup{
					"npm": {Patterns: []string{"*"}, UpdateTypes: []string{"minor", "patch"}, AppliesTo: "version-updates-and-security-updates"},
				},
			},
		},
		{
			name: "majors inside wildcard group",
			update: dependabotItem{
				Ecosystem: "cargo",
				Directory: "/bindings/rust",
				Groups: map[string]dependabotGroup{
					"cargo": {Patterns: []string{"*"}, UpdateTypes: []string{"minor", "patch", "major"}, AppliesTo: "version-updates"},
				},
			},
		},
		{
			name: "missing applies-to",
			update: dependabotItem{
				Ecosystem: "pip",
				Directory: "/bindings/python",
				Groups: map[string]dependabotGroup{
					"python": {Patterns: []string{"*"}, UpdateTypes: []string{"minor", "patch"}},
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := dependabotConfig{Version: 2, Updates: []dependabotItem{tc.update}}
			if err := validateDependabotGroups(cfg); err == nil {
				t.Fatal("expected unsafe group configuration to be rejected")
			}
		})
	}
}

func TestDependabotCoversEveryManifestDirectory(t *testing.T) {
	cfg := loadDependabotConfig(t)
	root := filepath.Join("..", "..")

	configured := map[string]map[string]bool{}
	for _, update := range cfg.Updates {
		if _, ok := configured[update.Ecosystem]; !ok {
			configured[update.Ecosystem] = map[string]bool{}
		}
		if configured[update.Ecosystem][update.Directory] {
			t.Errorf("duplicate dependabot entry for %s %s", update.Ecosystem, update.Directory)
		}
		configured[update.Ecosystem][update.Directory] = true
	}

	required := map[string]map[string]bool{
		"gomod":          {},
		"npm":            {},
		"cargo":          {},
		"pip":            {},
		"maven":          {},
		"github-actions": {"/": true},
	}
	workspaceCargo := map[string]bool{}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		switch d.Name() {
		case ".git", "node_modules", "vendor", "target", ".venv", "venv", ".terraform":
			if path != root {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		dir := "/"
		if rel != "." {
			dir = "/" + filepath.ToSlash(rel)
		}
		mark := func(ecosystem string) {
			required[ecosystem][dir] = true
		}
		if exists(filepath.Join(path, "go.mod")) {
			mark("gomod")
		}
		if exists(filepath.Join(path, "package.json")) {
			mark("npm")
		}
		if exists(filepath.Join(path, "Cargo.toml")) {
			data, readErr := os.ReadFile(filepath.Join(path, "Cargo.toml"))
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(data), "[workspace]") {
				workspaceCargo[dir] = true
			}
			mark("cargo")
		}
		if exists(filepath.Join(path, "pyproject.toml")) || exists(filepath.Join(path, "requirements.txt")) {
			mark("pip")
		}
		if exists(filepath.Join(path, "pom.xml")) {
			mark("maven")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}

	// Cargo workspace members are covered by the workspace-root update entry.
	for _, workspace := range mapKeys(workspaceCargo) {
		prefix := strings.TrimSuffix(workspace, "/") + "/"
		for cargoDir := range required["cargo"] {
			if cargoDir != workspace && strings.HasPrefix(cargoDir, prefix) {
				delete(required["cargo"], cargoDir)
			}
		}
	}

	for _, ecosystem := range []string{"gomod", "npm", "cargo", "pip", "maven", "github-actions"} {
		for dir := range required[ecosystem] {
			if !configured[ecosystem][dir] {
				t.Errorf("%s manifest at %s is not covered by .github/dependabot.yml", ecosystem, dir)
			}
		}
		for dir := range configured[ecosystem] {
			if !required[ecosystem][dir] {
				t.Errorf(".github/dependabot.yml configures %s at %s, but no matching manifest exists", ecosystem, dir)
			}
		}
	}
}

func TestDependabotKeepsPinnedReferenceImplementationIgnores(t *testing.T) {
	cfg := loadDependabotConfig(t)
	want := map[string]map[string]bool{
		"npm:/testdata/gen":           {"@stellar/stellar-sdk": true},
		"npm:/testdata/differential":  {"@stellar/stellar-sdk": true},
		"pip:/testdata/parity-python": {"stellar-sdk": true, "xdrlib3": true},
	}
	for _, update := range cfg.Updates {
		key := update.Ecosystem + ":" + update.Directory
		names, ok := want[key]
		if !ok {
			continue
		}
		got := map[string]bool{}
		for _, ig := range update.Ignore {
			got[ig.DependencyName] = true
		}
		for name := range names {
			if !got[name] {
				t.Errorf("%s lost ignore for pinned reference dependency %s", key, name)
			}
		}
		delete(want, key)
	}
	for key := range want {
		t.Errorf("missing dependabot entry %s for pinned reference dependencies", key)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
