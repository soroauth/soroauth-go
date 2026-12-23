package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestTableGaps pins what counts as a gap in the floor table, independently of
// the real tree: a package with neither a floor nor an exclusion, and an entry
// for a package that no longer exists. A package that is floored or excluded
// is never a gap.
func TestTableGaps(t *testing.T) {
	table := &File{
		Packages: map[string]Floor{
			"example/floored": {Measured: 80, Floor: 79.9, Reason: "r"},
			"example/gone":    {Measured: 80, Floor: 79.9, Reason: "r"},
		},
		Excluded: map[string]string{
			"example/excluded":      "no tests by design",
			"example/excluded-gone": "no tests by design",
		},
	}
	got := tableGaps(table, []string{"example/floored", "example/excluded", "example/untracked"})
	want := []string{
		"example/untracked: no floor in floors.json and not listed under excluded; measure it and add a floor, or exclude it with a reason",
		"example/gone: floor in floors.json but no such package (removed or renamed; update the table)",
		"example/excluded-gone: excluded in floors.json but no such package (removed or renamed; update the table)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tableGaps =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if gaps := tableGaps(table, []string{"example/floored", "example/gone", "example/excluded", "example/excluded-gone"}); len(gaps) != 0 {
		t.Errorf("a complete table reported gaps: %v", gaps)
	}
}

// TestEveryPackageHasAFloorOrAnExclusion is the gate that keeps the floor table
// complete (#780). The coverage run that would otherwise notice an untracked
// package lives in the push-to-main coverage job (ci-go.yml), which no pull
// request runs; ten packages reached main untracked that way. This test needs
// no coverage measurement, only `go list ./...` and the committed table, so it
// runs in `go test ./...` on every pull request, and a new package without a
// floor or a stated exclusion fails it before merge.
func TestEveryPackageHasAFloorOrAnExclusion(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Fatalf("this test lists packages with the go command, and it is not on PATH: %v", err)
	}
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	root := filepath.Dir(strings.TrimSpace(string(gomod)))

	cmd := exec.Command("go", "list", "-f", "{{.ImportPath}}", "./...")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list ./...: %v\n%s", err, stderr.String())
	}
	// Read the list the way the coverage job does, through loadPackages, so
	// both apply the same filtering.
	list := filepath.Join(t.TempDir(), "packages.txt")
	if err := os.WriteFile(list, out, 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := loadPackages(list)
	if err != nil {
		t.Fatal(err)
	}
	table, err := loadFloors(filepath.Join(root, "testdata", "coverage", "floors.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, gap := range tableGaps(table, pkgs) {
		t.Error(gap)
	}
}
