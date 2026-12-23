package soroauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// This file is the enforcement half of testdata/regressions/: one frozen
// input per correctness bug this library has shipped and then fixed, kept
// so the exact bytes that once produced wrong behaviour stay checked after
// the test written beside the fix has been refactored into something else.
// See testdata/regressions/README.md for the format and the rule that the
// set only ever grows, never shrinks silently.

// regressionEntry is the committed shape of one regression file.
type regressionEntry struct {
	Name           string `json:"name"`
	Issue          string `json:"issue"`
	Commit         string `json:"commit"`
	Description    string `json:"description"`
	API            string `json:"api"`
	EntryB64       string `json:"entry_b64"`
	ExpectSentinel string `json:"expect_sentinel"`
	ExpectText     string `json:"expect_text,omitempty"`
}

// regressionManifest is testdata/regressions/manifest.json, the append-only
// ledger: every name that has ever been added, and the subset that was
// deliberately removed, with a reason recorded for each.
type regressionManifest struct {
	Active  []string                    `json:"active"`
	Removed []regressionManifestRemoval `json:"removed"`
}

type regressionManifestRemoval struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// regressionSentinels maps the sentinel names a regression file may cite to
// the actual error values in errors.go. A name not listed here is a typo in
// the fixture, not a new sentinel this test should guess at, so it fails
// loudly in loadRegressionEntries rather than silently never matching.
var regressionSentinels = map[string]error{
	"ErrDecodeLimit":              ErrDecodeLimit,
	"ErrSourceAccountCredentials": ErrSourceAccountCredentials,
	"ErrUnsupportedCredentials":   ErrUnsupportedCredentials,
	"ErrNoMatchingCredentialNode": ErrNoMatchingCredentialNode,
	"ErrDuplicateDelegate":        ErrDuplicateDelegate,
	"ErrSignatureMismatch":        ErrSignatureMismatch,
	"ErrMissingSigner":            ErrMissingSigner,
	"ErrAlreadySigned":            ErrAlreadySigned,
	"ErrInvalidExpiration":        ErrInvalidExpiration,
	"ErrTooManySignatures":        ErrTooManySignatures,
}

// regressionAPIs maps the api field a regression file may cite to a call
// through this package's real exported entry point. Each regression input is
// run through exactly the API whose misbehaviour the fix addressed; adding a
// new one here is part of adding a regression entry that needs it.
var regressionAPIs = map[string]func(entryB64 string) error{
	"DecodeAuthorizationEntry": func(entryB64 string) error {
		_, err := DecodeAuthorizationEntry(entryB64)
		return err
	},
}

func loadRegressionEntries(t *testing.T) []regressionEntry {
	t.Helper()
	dir := filepath.Join("testdata", "regressions")
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatalf("globbing %s: %v", dir, err)
	}
	var out []regressionEntry
	for _, path := range files {
		if filepath.Base(path) == "manifest.json" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		var e regressionEntry
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&e); err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		if e.Name != strings.TrimSuffix(filepath.Base(path), ".json") {
			t.Fatalf("%s: name %q does not match its file name", path, e.Name)
		}
		if e.Issue == "" && e.Commit == "" {
			t.Fatalf("%s: neither issue nor commit is set; a regression entry must name where it came from", path)
		}
		if _, ok := regressionSentinels[e.ExpectSentinel]; !ok {
			t.Fatalf("%s: expect_sentinel %q is not a sentinel regressionSentinels knows", path, e.ExpectSentinel)
		}
		if _, ok := regressionAPIs[e.API]; !ok {
			t.Fatalf("%s: api %q is not an API regressionAPIs knows", path, e.API)
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func loadRegressionManifest(t *testing.T) regressionManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "regressions", "manifest.json"))
	if err != nil {
		t.Fatalf("reading manifest.json: %v", err)
	}
	var m regressionManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parsing manifest.json: %v", err)
	}
	return m
}

// TestRegressionCorpus is the regression check itself: every frozen input
// still produces the error the fix made it produce.
func TestRegressionCorpus(t *testing.T) {
	entries := loadRegressionEntries(t)
	if len(entries) == 0 {
		t.Fatal("testdata/regressions has no entries; see its README for how to add one")
	}
	for _, e := range entries {
		t.Run(e.Name, func(t *testing.T) {
			call := regressionAPIs[e.API]
			err := call(e.EntryB64)
			if err == nil {
				t.Fatalf("%s (%s): %s did not error on the regression input", e.Issue, e.Commit, e.API)
			}
			want := regressionSentinels[e.ExpectSentinel]
			if !errors.Is(err, want) {
				t.Fatalf("%s (%s): error %v does not match %s", e.Issue, e.Commit, err, e.ExpectSentinel)
			}
			if e.ExpectText != "" && !strings.Contains(err.Error(), e.ExpectText) {
				t.Fatalf("%s (%s): error %q does not mention %q", e.Issue, e.Commit, err, e.ExpectText)
			}
		})
	}
}

// TestRegressionManifestIsAppendOnly enforces the rule in the README: a name
// leaves the active set only by moving to manifest.json's removed list with
// a reason, never by the file quietly disappearing, and every file present
// must be one the manifest actually lists as active — the direction that
// catches forgetting to register a newly added entry.
func TestRegressionManifestIsAppendOnly(t *testing.T) {
	entries := loadRegressionEntries(t)
	manifest := loadRegressionManifest(t)

	present := make(map[string]bool, len(entries))
	for _, e := range entries {
		present[e.Name] = true
	}

	activeInManifest := make(map[string]bool, len(manifest.Active))
	for _, name := range manifest.Active {
		if activeInManifest[name] {
			t.Errorf("manifest.json lists %q as active more than once", name)
		}
		activeInManifest[name] = true
		if !present[name] {
			t.Errorf("manifest.json lists %q as active, but testdata/regressions/%s.json is missing: "+
				"a removal must move the name to the removed list with a reason, not just delete the file", name, name)
		}
	}

	removedNames := make(map[string]bool, len(manifest.Removed))
	for _, r := range manifest.Removed {
		if r.Reason == "" {
			t.Errorf("manifest.json's removed entry %q has no reason", r.Name)
		}
		if removedNames[r.Name] {
			t.Errorf("manifest.json lists %q as removed more than once", r.Name)
		}
		removedNames[r.Name] = true
		if activeInManifest[r.Name] {
			t.Errorf("%q is listed as both active and removed", r.Name)
		}
		if present[r.Name] {
			t.Errorf("%q is listed as removed but testdata/regressions/%s.json still exists", r.Name, r.Name)
		}
	}

	for name := range present {
		if !activeInManifest[name] {
			t.Errorf("testdata/regressions/%s.json exists but is not listed in manifest.json's active set", name)
		}
	}
}

// Both tests above read from the corpus's documented layout; this one checks
// the layout assumption they depend on has not silently moved, the same way
// TestFrozenSetIsSeparateFromVectors checks testdata/frozen's.
func TestRegressionCorpusHasItsOwnDirectory(t *testing.T) {
	info, err := os.Stat(filepath.Join("testdata", "regressions"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("testdata/regressions must be a directory")
	}
	if _, err := os.Stat(filepath.Join("testdata", "frozen")); err != nil {
		t.Skip("testdata/frozen not present; nothing to distinguish from")
	}
	absRegressions, err := filepath.Abs(filepath.Join("testdata", "regressions"))
	if err != nil {
		t.Fatal(err)
	}
	absFrozen, err := filepath.Abs(filepath.Join("testdata", "frozen"))
	if err != nil {
		t.Fatal(err)
	}
	if absRegressions == absFrozen {
		t.Fatalf("testdata/regressions must not be testdata/frozen: %s", fmt.Sprintf("%s == %s", absRegressions, absFrozen))
	}
}
