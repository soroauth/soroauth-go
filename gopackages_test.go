package soroauth

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestGoPackageGraphHoldsOnlyThisRepositorysPackages keeps third-party
// directories out of this module's package graph (#781).
//
// `npm ci` at the root installed node_modules/flatted/golang/pkg/flatted, a Go
// package that `go list ./...` then reported as
// github.com/soroauth/soroauth-go/node_modules/flatted/golang/pkg/flatted. So
// `go vet ./...`, `go test ./...` and the coverage run all reached code that
// arrived through npm and that nobody reviews as Go. That is a supply-chain
// surface, not only untidiness: a compromised npm release could ship a Go
// file that this module's own test run compiles and executes. The fix is the
// `ignore node_modules` directive in go.mod. This test fails if it goes
// missing, whether or not npm has run on the machine, since CI installs
// node_modules in some jobs and not in others.
func TestGoPackageGraphHoldsOnlyThisRepositorysPackages(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatalf("this test runs the go command, and it is not on PATH: %v", err)
	}

	// The live tree: whatever is installed right now, every package
	// `go list ./...` reports must be one the repository owns. A package in a
	// node_modules directory, or in any directory git ignores, is not.
	t.Run("live tree", func(t *testing.T) {
		if _, err := exec.LookPath("git"); err != nil {
			t.Fatalf("this test asks git which directories are ignored, and git is not on PATH: %v", err)
		}
		root := moduleRootDir(t)
		var rels []string
		for _, dir := range goListDirs(t, root, nil) {
			rel, err := filepath.Rel(root, dir)
			if err != nil {
				t.Fatal(err)
			}
			rels = append(rels, filepath.ToSlash(rel))
		}
		for _, rel := range rels {
			if hasSegment(rel, "node_modules") {
				t.Errorf("go list ./... reports a package under node_modules: %s", rel)
			}
		}
		cmd := exec.Command("git", "check-ignore", "--stdin")
		cmd.Dir = root
		cmd.Stdin = strings.NewReader(strings.Join(rels, "\n") + "\n")
		out, err := cmd.Output()
		// check-ignore exits 1 when no path is ignored, which is the pass.
		if code := exitCodeOf(err); code != 0 && code != 1 {
			t.Fatalf("git check-ignore: %v", err)
		}
		for _, rel := range strings.Fields(string(out)) {
			t.Errorf("go list ./... reports a package in a directory git ignores, so its code is not this repository's: %s", rel)
		}
	})

	// The directive itself, independent of whether npm has run: this module's
	// go.mod, applied to a scratch tree that has Go packages under
	// node_modules at the root and nested inside an npm project, must list
	// neither. The control package proves the listing ran and found packages,
	// so an empty result cannot pass by accident.
	t.Run("go.mod directive", func(t *testing.T) {
		root := moduleRootDir(t)
		// go list reports resolved paths, and on macOS the temporary
		// directory sits behind a symlink (/var -> /private/var).
		scratch, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"go.mod", "go.sum"} {
			data, err := os.ReadFile(filepath.Join(root, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(scratch, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write := func(rel, pkg string) {
			t.Helper()
			path := filepath.Join(scratch, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("package "+pkg+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("own/own.go", "own")
		write("node_modules/flatted/golang/pkg/flatted/flatted.go", "flatted")
		write("wasm/ts/node_modules/dep/dep.go", "dep")

		// No network and no workspace: the listing must come from go.mod
		// alone.
		env := []string{"GOPROXY=off", "GOWORK=off", "GOFLAGS=-mod=readonly"}
		var rels []string
		for _, dir := range goListDirs(t, scratch, env) {
			rel, err := filepath.Rel(scratch, dir)
			if err != nil {
				t.Fatal(err)
			}
			rels = append(rels, filepath.ToSlash(rel))
		}
		if !slices.Contains(rels, "own") {
			t.Fatalf("go list ./... in the scratch module did not list its own package, so it proves nothing: %v", rels)
		}
		for _, rel := range rels {
			if hasSegment(rel, "node_modules") {
				t.Errorf("go.mod no longer keeps node_modules out of the package graph: go list ./... reports %s", rel)
			}
		}
	})
}

// moduleRootDir returns the directory holding this module's go.mod.
func moduleRootDir(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == os.DevNull {
		t.Fatal("go env GOMOD reports no module")
	}
	return filepath.Dir(gomod)
}

// goListDirs runs `go list -f {{.Dir}} ./...` in dir and returns each
// package's directory.
func goListDirs(t *testing.T, dir string, env []string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-f", "{{.Dir}}", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list ./... in %s: %v\n%s", dir, err, stderr.String())
	}
	return strings.Fields(string(out))
}

func hasSegment(rel, segment string) bool {
	return slices.Contains(strings.Split(rel, "/"), segment)
}

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}
