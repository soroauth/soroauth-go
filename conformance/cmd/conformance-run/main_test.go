package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-go/conformance"
)

const (
	cases   = "../../../testdata/conformance/cases.json"
	vectors = "../../../testdata/vectors"
)

// TestMain lets the test binary stand in for the runner itself, so -answer can
// be used as the implementation under test.
func TestMain(m *testing.M) {
	if os.Getenv("CONFORMANCE_RUN_CHILD") != "" {
		os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func TestRunOracle(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{{cases}, {cases, vectors}} {
		out.Reset()
		if code := run(args, nil, &out, io.Discard); code != 0 || !strings.Contains(out.String(), `"ok":true`) {
			t.Fatalf("run(%v) = %d", args, code)
		}
	}
}

func TestRunExternal(t *testing.T) {
	t.Setenv("CONFORMANCE_RUN_CHILD", "1")
	var out bytes.Buffer
	if code := run([]string{cases, "--", os.Args[0], "-answer"}, nil, &out, io.Discard); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	var report conformance.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || !report.Pass {
		t.Fatalf("report %+v, %v", report, err)
	}
	// Running the oracle mode ignores stdin, so it is a wrong implementation.
	if code := run([]string{cases, "--", os.Args[0], "no-such-file"}, nil, io.Discard, io.Discard); code != 1 {
		t.Fatalf("a wrong implementation: exit %d, want 1", code)
	}
}

func TestRunAnswerRejectsGarbage(t *testing.T) {
	if code := run([]string{"-answer"}, strings.NewReader("nope"), io.Discard, io.Discard); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

func TestRunUsageAndSetupErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"-nope"}, 2},
		{[]string{cases, "--"}, 2},
		{[]string{"missing.json"}, 1},
		{[]string{"missing.json", "--", "x"}, 2},
		{[]string{cases, "no-such-dir", "--", "x"}, 2},
		{[]string{cases, "--", "./no-such-program"}, 2},
	} {
		if code := run(tc.args, nil, io.Discard, io.Discard); code != tc.code {
			t.Errorf("run(%q) = %d, want %d", tc.args, code, tc.code)
		}
	}
}

// failingWriter stands in for a full disk.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestRunReportsAWriteFailure proves a baseline that could not be written
// exits non-zero instead of leaving a truncated file that diffs as a pass.
//
// Carried over from the version of this file on main, which arrived in #939
// while this branch was rewriting the same runner. The rest of that file's
// cases are covered here by TestRunOracle and TestRunUsageAndSetupErrors; this
// one is not, and the path it covers — a write that fails midway — is the one
// that would otherwise produce a short baseline nobody notices.
func TestRunReportsAWriteFailure(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{cases}, nil, failingWriter{}, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "writing NDJSON row: disk full") {
		t.Errorf("stderr %q does not name the write failure", stderr.String())
	}
}
