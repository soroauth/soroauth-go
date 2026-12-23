package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

type runnerCall struct {
	dir  string
	name string
	args []string
}

type fakeRunner struct {
	calls   []runnerCall
	results map[string]fakeResult
}

type fakeResult struct {
	output string
	err    error
}

func (r *fakeRunner) Run(_ context.Context, dir, name string, args ...string) (string, error) {
	r.calls = append(r.calls, runnerCall{dir: dir, name: name, args: append([]string(nil), args...)})
	key := name + " " + strings.Join(args, " ")
	if result, ok := r.results[key]; ok {
		return result.output, result.err
	}
	return "", nil
}

func TestRegenerateGoldenVectors(t *testing.T) {
	const root = "/repo"
	genDir := filepath.Join(root, "testdata", "gen")

	t.Run("regenerates both vector sets and requires a clean tree", func(t *testing.T) {
		runner := &fakeRunner{results: map[string]fakeResult{
			"npm ci":               {output: "added 1 package"},
			"node gen.mjs":         {},
			"node gen-passkey.mjs": {},
			"git diff --exit-code -- testdata/vectors testdata/frozen":   {},
			"git status --porcelain -- testdata/vectors testdata/frozen": {},
		}}
		if err := regenerateGoldenVectors(context.Background(), root, runner); err != nil {
			t.Fatalf("regenerateGoldenVectors() error = %v", err)
		}
		want := []runnerCall{
			{dir: genDir, name: "npm", args: []string{"ci"}},
			{dir: genDir, name: "node", args: []string{"gen.mjs"}},
			{dir: genDir, name: "node", args: []string{"gen-passkey.mjs"}},
			{dir: root, name: "git", args: []string{"diff", "--exit-code", "--", "testdata/vectors", "testdata/frozen"}},
			{dir: root, name: "git", args: []string{"status", "--porcelain", "--", "testdata/vectors", "testdata/frozen"}},
		}
		if len(runner.calls) != len(want) {
			t.Fatalf("runner calls = %+v, want %d calls", runner.calls, len(want))
		}
		for i := range want {
			got := runner.calls[i]
			if got.dir != want[i].dir || got.name != want[i].name || strings.Join(got.args, " ") != strings.Join(want[i].args, " ") {
				t.Fatalf("call %d = %+v, want %+v", i, got, want[i])
			}
		}
	})

	for _, test := range []struct {
		name      string
		results   map[string]fakeResult
		wantErr   string
		wantCalls int
	}{
		{
			name:      "npm ci failure refuses release",
			results:   map[string]fakeResult{"npm ci": {output: "EAI_AGAIN registry unreachable", err: errors.New("exit status 1")}},
			wantErr:   "golden vectors: regenerate with npm ci: exit status 1: EAI_AGAIN registry unreachable",
			wantCalls: 1,
		},
		{
			name: "generator pin refusal is surfaced",
			results: map[string]fakeResult{
				"npm ci":       {},
				"node gen.mjs": {output: "Error: refusing to generate vectors: @stellar/stellar-sdk is 17.2.0, expected 17.1.0", err: errors.New("exit status 1")},
			},
			wantErr:   "refusing to generate vectors: @stellar/stellar-sdk is 17.2.0, expected 17.1.0",
			wantCalls: 2,
		},
		{
			name: "passkey generator failure is surfaced",
			results: map[string]fakeResult{
				"npm ci":               {},
				"node gen.mjs":         {},
				"node gen-passkey.mjs": {output: "pinned package missing", err: errors.New("exit status 1")},
			},
			wantErr:   "golden vectors: regenerate with node gen-passkey.mjs: exit status 1: pinned package missing",
			wantCalls: 3,
		},
		{
			name: "drifted committed vector names the file",
			results: map[string]fakeResult{
				"npm ci":               {},
				"node gen.mjs":         {},
				"node gen-passkey.mjs": {},
				"git diff --exit-code -- testdata/vectors testdata/frozen": {
					output: "diff --git a/testdata/vectors/v2_single.json b/testdata/vectors/v2_single.json\n--- a/testdata/vectors/v2_single.json\n+++ b/testdata/vectors/v2_single.json\n",
					err:    errors.New("exit status 1"),
				},
			},
			wantErr:   "testdata/vectors/v2_single.json",
			wantCalls: 4,
		},
		{
			name: "git diff failure without a diff is not reported as drift",
			results: map[string]fakeResult{
				"npm ci":               {},
				"node gen.mjs":         {},
				"node gen-passkey.mjs": {},
				"git diff --exit-code -- testdata/vectors testdata/frozen": {output: "fatal: not a git repository", err: errors.New("exit status 128")},
			},
			wantErr:   "golden vectors: git diff failed",
			wantCalls: 4,
		},
		{
			name: "untracked regenerated vector is drift",
			results: map[string]fakeResult{
				"npm ci":               {},
				"node gen.mjs":         {},
				"node gen-passkey.mjs": {},
				"git diff --exit-code -- testdata/vectors testdata/frozen":   {},
				"git status --porcelain -- testdata/vectors testdata/frozen": {output: "?? testdata/vectors/new.json\n"},
			},
			wantErr:   "changed or untracked files: ?? testdata/vectors/new.json",
			wantCalls: 5,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			runner := &fakeRunner{results: test.results}
			err := regenerateGoldenVectors(context.Background(), root, runner)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("regenerateGoldenVectors() error = %v, want substring %q", err, test.wantErr)
			}
			if len(runner.calls) != test.wantCalls {
				t.Fatalf("runner calls = %d, want %d", len(runner.calls), test.wantCalls)
			}
		})
	}
}

func TestChangedVectorPaths(t *testing.T) {
	for _, test := range []struct {
		name string
		diff string
		want string
	}{
		{
			name: "extracts unique modified paths",
			diff: "diff --git a/testdata/vectors/a.json b/testdata/vectors/a.json\n+++ b/testdata/vectors/a.json\n+++ b/testdata/vectors/a.json\n+++ b/testdata/frozen/b.json\n",
			want: "testdata/vectors/a.json, testdata/frozen/b.json",
		},
		{
			name: "ignores deleted files and unrelated lines",
			diff: "--- a/testdata/vectors/gone.json\n+++ /dev/null\n+fake line\n",
			want: "",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := changedVectorPaths(test.diff); got != test.want {
				t.Fatalf("changedVectorPaths() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestExecCommandRunner(t *testing.T) {
	output, err := execCommandRunner{}.Run(context.Background(), t.TempDir(), "sh", "-c", "echo hello; exit 7")
	if err == nil || !strings.Contains(err.Error(), "exit status 7") {
		t.Fatalf("Run() error = %v, want exit status", err)
	}
	if strings.TrimSpace(output) != "hello" {
		t.Fatalf("Run() output = %q, want hello", output)
	}
}
