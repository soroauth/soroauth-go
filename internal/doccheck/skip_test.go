package doccheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// expectedSkipCount is the committed shape of
// testdata/skips/expected-skip-count.json.
type expectedSkipCount struct {
	Count int    `json:"count"`
	Note  string `json:"note"`
}

// TestNoSkipWithoutAReason fails the build when any first-party t.Skip or
// t.Skipf call carries no reason argument (#798). An unexplained skip and a
// legitimate one (missing tool, wrong platform) look identical in test
// output; requiring a reason string is what tells them apart.
func TestNoSkipWithoutAReason(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	sites, err := WalkSkips(root)
	if err != nil {
		t.Fatalf("walk skip sites: %v", err)
	}
	for _, s := range sites {
		if !s.HasReason {
			t.Errorf("%s", SkipViolation{Position: s.Position, Call: s.Call})
		}
	}
}

// TestSkipCountMatchesCommitted fails when the total number of first-party
// t.Skip/t.Skipf call sites differs from the count committed in
// testdata/skips/expected-skip-count.json (#798).
//
// A skip count that only ever goes up is the signal that something stopped
// testing without anyone deciding that was fine. This test makes raising
// that count a deliberate, reviewable edit: a contributor who adds a new
// skip must also bump this file in the same commit, with a reason, or CI
// fails.
//
// The count is allowed to fall (a skip removed, or a skip tightened into a
// real assertion) without touching the committed file, since a falling
// count is never the failure mode this check exists to catch.
func TestSkipCountMatchesCommitted(t *testing.T) {
	root, err := moduleRoot()
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	sites, err := WalkSkips(root)
	if err != nil {
		t.Fatalf("walk skip sites: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(root, "testdata", "skips", "expected-skip-count.json"))
	if err != nil {
		t.Fatalf("read expected-skip-count.json: %v", err)
	}
	var want expectedSkipCount
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("parse expected-skip-count.json: %v", err)
	}

	if len(sites) > want.Count {
		t.Errorf("skip count grew from %d to %d; if the new skip(s) are legitimate, raise testdata/skips/expected-skip-count.json deliberately in this commit and say why", want.Count, len(sites))
	}
	if len(sites) < want.Count {
		t.Errorf("skip count fell from %d to %d; lower testdata/skips/expected-skip-count.json to match so it keeps tracking the real total", want.Count, len(sites))
	}
}
