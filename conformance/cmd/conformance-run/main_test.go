package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-go/conformance"
)

var (
	casesPath  = filepath.Join("..", "..", "..", "testdata", "conformance", "cases.json")
	vectorsDir = filepath.Join("..", "..", "..", "testdata", "vectors")
)

// TestRunWritesTheGoBaseline proves the runner's NDJSON is exactly what the Go
// oracle computes for the committed corpus, one row per case in corpus order.
// That output is the Go baseline every other binding's runner is compared
// with, so a runner that dropped, reordered or re-encoded a row would make
// the cross-language comparison wrong without failing it.
func TestRunWritesTheGoBaseline(t *testing.T) {
	f, err := conformance.Load(casesPath)
	if err != nil {
		t.Fatalf("loading the committed corpus: %v", err)
	}
	results, err := conformance.Run(f, vectorsDir)
	if err != nil {
		t.Fatalf("running the Go oracle: %v", err)
	}
	var want bytes.Buffer
	enc := json.NewEncoder(&want)
	enc.SetEscapeHTML(false)
	for _, r := range results {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}

	for _, tt := range []struct {
		name string
		args []string
	}{
		// The vectors directory defaults to ../vectors beside the cases file.
		{"default vectors dir", []string{"conformance-run", casesPath}},
		{"explicit vectors dir", []string{"conformance-run", casesPath, vectorsDir}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != 0 {
				t.Fatalf("exit %d, want 0; stderr: %s", code, stderr.String())
			}
			if stdout.String() != want.String() {
				t.Errorf("runner output differs from the Go oracle\n got: %s\nwant: %s", stdout.String(), want.String())
			}
			rows := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
			if len(rows) != len(f.Cases) {
				t.Fatalf("%d rows for %d cases", len(rows), len(f.Cases))
			}
			for i, row := range rows {
				var r conformance.Result
				if err := json.Unmarshal([]byte(row), &r); err != nil {
					t.Fatalf("row %d is not JSON: %v", i, err)
				}
				if r.ID != f.Cases[i].ID {
					t.Errorf("row %d has id %q, want %q (corpus order)", i, r.ID, f.Cases[i].ID)
				}
			}
			if stderr.Len() != 0 {
				t.Errorf("unexpected stderr: %s", stderr.String())
			}
		})
	}
}

// TestRunRefuses pins each failure to its exit status and message, so a
// caller scripting the runner can tell a usage mistake from a corpus that
// would not load, and neither ever writes a partial baseline.
func TestRunRefuses(t *testing.T) {
	for _, tt := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{"no arguments", []string{"conformance-run"}, 2, "usage: conformance-run"},
		{"too many arguments", []string{"conformance-run", casesPath, vectorsDir, "extra"}, 2, "usage: conformance-run"},
		{"missing cases file", []string{"conformance-run", filepath.Join(t.TempDir(), "absent.json")}, 1, "absent.json"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != tt.wantCode {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr %q does not contain %q", stderr.String(), tt.wantStderr)
			}
			if stdout.Len() != 0 {
				t.Errorf("a refused run wrote to stdout: %q", stdout.String())
			}
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestRunReportsAWriteFailure proves a baseline that could not be written
// exits non-zero instead of leaving a truncated file that diffs as a pass.
func TestRunReportsAWriteFailure(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{"conformance-run", casesPath}, failingWriter{}, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "writing NDJSON row: disk full") {
		t.Errorf("stderr %q does not name the write failure", stderr.String())
	}
}
