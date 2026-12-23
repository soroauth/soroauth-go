package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// startupBudgetFile is the committed shape of testdata/cli/startup-budget.json.
// See that file's "note" field for the measurement method and the reasoning
// behind the slack in budget_ms (#796): startup time is noisy on shared CI
// runners, so the budget leaves generous headroom over a measured baseline
// rather than a tight bound, the same policy the coverage floors elsewhere
// in this repository state for the same reason.
type startupBudgetFile struct {
	Note     string                   `json:"note"`
	MedianOf int                      `json:"median_of"`
	Budgets  map[string]startupBudget `json:"budgets"`
}

type startupBudget struct {
	Args     []string `json:"args"`
	BudgetMs int64    `json:"budget_ms"`
}

// entryB64ForStartup returns a real, signed entry (from an existing golden
// vector) to substitute for the ENTRY_B64 placeholder in the budget file, so
// payload/inspect do real decode-and-report work rather than failing fast
// on a usage error, which would make the measurement meaningless.
func entryB64ForStartup(t *testing.T) string {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "vectors", "legacy_single_testnet.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden vector for startup test: %v", err)
	}
	var v struct {
		SignedEntryXDR string `json:"signed_entry_xdr"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse golden vector for startup test: %v", err)
	}
	if v.SignedEntryXDR == "" {
		t.Fatal("golden vector has no signed_entry_xdr")
	}
	return v.SignedEntryXDR
}

// buildSoroauthBinary compiles cmd/soroauth once into a temp directory and
// returns the binary's path. Measuring `go run` would time the compiler, not
// the CLI, so every subcommand under test is measured against the same
// already-built binary.
func buildSoroauthBinary(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "soroauth-startup-test")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build cmd/soroauth: %v\n%s", err, out)
	}
	return bin
}

// timeToFirstOutput runs bin with args and returns the wall-clock duration
// from process Start() to the first byte read off either its stdout or
// stderr pipe (whichever arrives first), which is the "first output" the
// issue asks to gate (#796). Both streams matter: a usage error on stderr is
// still a process producing its first output, and every subcommand in the
// budget file is expected to succeed and write to stdout.
func timeToFirstOutput(t *testing.T, bin string, args []string) time.Duration {
	t.Helper()
	cmd := exec.Command(bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s %v: %v", bin, args, err)
	}

	firstByte := make(chan time.Duration, 2)
	readOne := func(r interface{ Read([]byte) (int, error) }) {
		buf := make([]byte, 1)
		if _, err := r.Read(buf); err == nil {
			firstByte <- time.Since(start)
		}
	}
	go readOne(stdout)
	go readOne(stderr)

	var elapsed time.Duration
	select {
	case elapsed = <-firstByte:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("%s %v produced no output within 10s", bin, args)
	}

	// Drain and wait so the child does not leak; its exit status is not
	// this test's concern, only how fast it starts producing output.
	go func() {
		_, _ = stdout.Read(make([]byte, 4096))
		_, _ = stderr.Read(make([]byte, 4096))
	}()
	_ = cmd.Wait()
	return elapsed
}

// median returns the middle value of a sorted-in-place copy of durations.
// Used instead of the mean because a single slow run (a scheduler hiccup, a
// one-off antivirus scan of the freshly built binary) should not move the
// gate by itself, which is the whole point of measuring several runs.
func median(durations []time.Duration) time.Duration {
	cp := append([]time.Duration(nil), durations...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp[len(cp)/2]
}

// TestCLIStartupBudget measures wall-clock time from process start to first
// output for the subcommands named in testdata/cli/startup-budget.json and
// fails if the median of several runs exceeds the committed budget (#796).
func TestCLIStartupBudget(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "cli", "startup-budget.json"))
	if err != nil {
		t.Fatalf("read startup-budget.json: %v", err)
	}
	var budgetFile startupBudgetFile
	if err := json.Unmarshal(raw, &budgetFile); err != nil {
		t.Fatalf("parse startup-budget.json: %v", err)
	}
	if strings.TrimSpace(budgetFile.Note) == "" {
		t.Fatal("startup-budget.json must state its measurement method in \"note\"")
	}
	if budgetFile.MedianOf < 3 {
		t.Fatalf("median_of must be at least 3 to be a real median, got %d", budgetFile.MedianOf)
	}
	for name, b := range budgetFile.Budgets {
		if b.BudgetMs <= 0 {
			t.Fatalf("budget for %s must be positive", name)
		}
		if len(b.Args) == 0 {
			t.Fatalf("budget for %s has no args", name)
		}
	}
	for _, want := range []string{"payload", "inspect", "version"} {
		if _, ok := budgetFile.Budgets[want]; !ok {
			t.Fatalf("startup-budget.json must budget %q (#796 requires at least payload, inspect and version)", want)
		}
	}

	bin := buildSoroauthBinary(t)
	entryB64 := entryB64ForStartup(t)

	names := make([]string, 0, len(budgetFile.Budgets))
	for name := range budgetFile.Budgets {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		b := budgetFile.Budgets[name]
		t.Run(name, func(t *testing.T) {
			args := make([]string, len(b.Args))
			for i, a := range b.Args {
				args[i] = strings.ReplaceAll(a, "ENTRY_B64", entryB64)
			}

			runs := make([]time.Duration, budgetFile.MedianOf)
			for i := range runs {
				runs[i] = timeToFirstOutput(t, bin, args)
			}
			got := median(runs)
			budget := time.Duration(b.BudgetMs) * time.Millisecond

			t.Logf("%s: runs=%v median=%s budget=%s", name, runs, got, budget)
			if got > budget {
				t.Errorf("soroauth %s startup regressed: median time-to-first-output %s exceeds budget %s (%d runs: %v). "+
					"If this is an intentional cost (a new dependency doing init work), raise budget_ms in "+
					"testdata/cli/startup-budget.json in this commit and say why in the commit body.",
					name, got, budget, len(runs), runs)
			}
		})
	}
}
