package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func parseTriggerWorkflow(t *testing.T, file, body string) Workflow {
	t.Helper()
	if !strings.Contains(body, "jobs:") {
		body += "\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n"
	}
	wf, err := ParseWorkflow(file, []byte(body))
	if err != nil {
		t.Fatalf("ParseWorkflow(%s): %v", file, err)
	}
	return wf
}

func TestParseTriggers(t *testing.T) {
	t.Run("scalar event", func(t *testing.T) {
		wf := parseTriggerWorkflow(t, "w.yml", "on: push\n")
		if _, ok := wf.Triggers.Events["push"]; !ok || len(wf.Triggers.Events) != 1 {
			t.Fatalf("triggers = %+v, want push", wf.Triggers.Events)
		}
	})
	t.Run("event list", func(t *testing.T) {
		wf := parseTriggerWorkflow(t, "w.yml", "on: [push, pull_request]\n")
		if _, ok := wf.Triggers.Events["pull_request"]; !ok {
			t.Fatalf("triggers = %+v, want pull_request", wf.Triggers.Events)
		}
	})
	t.Run("mapping with filters", func(t *testing.T) {
		wf := parseTriggerWorkflow(t, "w.yml", `on:
  pull_request:
    paths:
      - "src/**"
      - "!src/docs/**"
    paths-ignore: ["README.md"]
    types: [opened, synchronize]
  push:
    branches: main
    tags:
      - "v*"
  schedule:
    - cron: '0 0 * * *'
  workflow_dispatch:
`)
		pr := wf.Triggers.Events["pull_request"]
		if strings.Join(pr.Paths, ",") != "src/**,!src/docs/**" {
			t.Fatalf("pull_request paths = %v", pr.Paths)
		}
		if strings.Join(pr.PathsIgnore, ",") != "README.md" {
			t.Fatalf("pull_request paths-ignore = %v", pr.PathsIgnore)
		}
		if strings.Join(pr.Types, ",") != "opened,synchronize" {
			t.Fatalf("pull_request types = %v", pr.Types)
		}
		push := wf.Triggers.Events["push"]
		if strings.Join(push.Branches, ",") != "main" || strings.Join(push.Tags, ",") != "v*" {
			t.Fatalf("push = %+v", push)
		}
		if _, ok := wf.Triggers.Events["schedule"]; !ok {
			t.Fatalf("missing schedule event: %+v", wf.Triggers.Events)
		}
	})
}

func TestPathMatchesPattern(t *testing.T) {
	for _, test := range []struct {
		pattern string
		path    string
		want    bool
	}{
		{"*.go", "main.go", true},
		{"*.go", "cmd/main.go", false},
		{"**/*.go", "cmd/main.go", true},
		{"**/*.go", "main.go", true},
		{"cmd/**", "cmd/a/b.go", true},
		{"cmd/**", "cmd/a.go", true},
		{"cmd/**", "server/a.go", false},
		{"**/testdata/vectors/**", "testdata/vectors/a.json", true},
		{"**/testdata/vectors/**", "a/testdata/vectors/b/c.json", true},
		{"examples/browser-passkey/**", "examples/browser-passkey/app.js", true},
		{"terraform/**", "terraform/aws/main.tf", true},
		{"src/?.js", "src/a.js", true},
		{"src/?.js", "src/ab.js", false},
		{"src/[ab].js", "src/a.js", true},
		{"src/[!ab].js", "src/a.js", false},
		{"src/[!ab].js", "src/c.js", true},
		{".github/workflows/ci.yml", ".github/workflows/ci.yml", true},
		{"Dockerfile", "./Dockerfile", true},
	} {
		if got := pathMatchesPattern(test.pattern, test.path); got != test.want {
			t.Errorf("pathMatchesPattern(%q, %q) = %v, want %v", test.pattern, test.path, got, test.want)
		}
	}
}

func TestMatchOrderedPatterns(t *testing.T) {
	patterns := []string{"src/**", "!src/generated/**"}
	if !matchOrderedPatterns(patterns, "src/main.go") {
		t.Fatal("src/main.go should match")
	}
	if matchOrderedPatterns(patterns, "src/generated/x.go") {
		t.Fatal("src/generated/x.go should be negated")
	}
	if matchOrderedPatterns(patterns, "README.md") {
		t.Fatal("README.md should not match")
	}
}

func TestCheckPullRequestWorkflows(t *testing.T) {
	pushOnly := parseTriggerWorkflow(t, "ci-go.yml", `on:
  push:
    branches: [main]
    paths:
      - '*.go'
      - '.github/workflows/ci-go.yml'
  workflow_dispatch:
`)
	filteredNoSelf := parseTriggerWorkflow(t, "ci-offline.yml", `on:
  pull_request:
    paths:
      - "examples/browser-passkey/**"
`)
	filteredWithSelf := parseTriggerWorkflow(t, "ci-browser.yml", `on:
  pull_request:
    paths:
      - "examples/browser-passkey/**"
      - ".github/workflows/ci-browser.yml"
`)
	tagOnly := parseTriggerWorkflow(t, "release.yml", `on:
  push:
    tags:
      - 'v*'
`)
	scheduled := parseTriggerWorkflow(t, "fuzz.yml", `on:
  schedule:
    - cron: '0 3 * * *'
  push:
    branches: [main]
  workflow_dispatch:
`)
	workflowRunOnly := parseTriggerWorkflow(t, "after-ci.yml", `on:
  workflow_run:
    workflows: [ci]
    types: [completed]
  workflow_dispatch:
`)
	commentGate := parseTriggerWorkflow(t, "merge-gate.yml", `on:
  issue_comment:
    types: [created]
  workflow_run:
    workflows: [ci, security]
    types: [completed]
  schedule:
    - cron: "*/10 * * * *"
  workflow_dispatch:
`)
	manualOnly := parseTriggerWorkflow(t, "manual.yml", "on: workflow_dispatch\n")
	branchFiltered := parseTriggerWorkflow(t, "branched.yml", `on:
  pull_request:
    branches: [main]
`)
	ignoredOnly := parseTriggerWorkflow(t, "ignored.yml", `on:
  pull_request:
    paths-ignore:
      - ".github/workflows/**"
`)
	ignoredSome := parseTriggerWorkflow(t, "ignored-some.yml", `on:
  pull_request:
    paths-ignore:
      - "docs/**"
`)
	closedOnly := parseTriggerWorkflow(t, "closed.yml", `on:
  pull_request:
    types: [closed]
`)

	workflows := []Workflow{pushOnly, filteredNoSelf, filteredWithSelf, tagOnly, scheduled, workflowRunOnly, commentGate, manualOnly, branchFiltered, ignoredOnly, ignoredSome, closedOnly}

	for _, test := range []struct {
		name         string
		changedFiles []string
		baseBranch   string
		wantFlagged  []string
		wantReason   map[string]string
	}{
		{
			name:         "push-only workflow edited on PR is flagged naming trigger and path filter",
			changedFiles: []string{".github/workflows/ci-go.yml"},
			wantFlagged:  []string{"ci-go.yml"},
			wantReason:   map[string]string{"ci-go.yml": "push (branches: main; paths: *.go, .github/workflows/ci-go.yml)"},
		},
		{
			name:         "filtered PR workflow missing its own path is flagged naming paths filter",
			changedFiles: []string{".github/workflows/ci-offline.yml"},
			wantFlagged:  []string{"ci-offline.yml"},
			wantReason:   map[string]string{"ci-offline.yml": "paths filter [examples/browser-passkey/**]"},
		},
		{
			name:         "filtered PR workflow listing its own path is unflagged",
			changedFiles: []string{".github/workflows/ci-browser.yml"},
			wantFlagged:  nil,
		},
		{
			name:         "another changed file matching the filter makes the workflow run",
			changedFiles: []string{".github/workflows/ci-offline.yml", "examples/browser-passkey/app.js"},
			wantFlagged:  nil,
		},
		{
			name:         "tag-only workflow is exempt",
			changedFiles: []string{".github/workflows/release.yml"},
			wantFlagged:  nil,
		},
		{
			name:         "schedule and dispatch workflow is exempt",
			changedFiles: []string{".github/workflows/fuzz.yml"},
			wantFlagged:  nil,
		},
		{
			name:         "workflow_run and dispatch workflow is exempt",
			changedFiles: []string{".github/workflows/after-ci.yml"},
			wantFlagged:  nil,
		},
		{
			// The merge gate runs from main on comments and finished runs by
			// design, so it never runs as the pull request's own workflow.
			name:         "issue_comment, workflow_run and schedule workflow is exempt",
			changedFiles: []string{".github/workflows/merge-gate.yml"},
			wantFlagged:  nil,
		},
		{
			name:         "manual-only workflow is flagged with manual run instructions",
			changedFiles: []string{".github/workflows/manual.yml"},
			wantFlagged:  []string{"manual.yml"},
			wantReason:   map[string]string{"manual.yml": "gh workflow run manual.yml"},
		},
		{
			name:         "pull_request branch filter mismatch is flagged naming branches filter",
			changedFiles: []string{".github/workflows/branched.yml"},
			baseBranch:   "feature",
			wantFlagged:  []string{"branched.yml"},
			wantReason:   map[string]string{"branched.yml": `branches filter [main] does not match base branch "feature"`},
		},
		{
			name:         "pull_request branch filter match is unflagged",
			changedFiles: []string{".github/workflows/branched.yml"},
			baseBranch:   "main",
			wantFlagged:  nil,
		},
		{
			name:         "paths-ignore excluding the workflow edit is flagged",
			changedFiles: []string{".github/workflows/ignored.yml"},
			wantFlagged:  []string{"ignored.yml"},
			wantReason:   map[string]string{"ignored.yml": "paths-ignore filter [.github/workflows/**]"},
		},
		{
			name:         "paths-ignore does not flag when another changed file is not ignored",
			changedFiles: []string{".github/workflows/ignored-some.yml", "main.go"},
			wantFlagged:  nil,
		},
		{
			name:         "pull_request types filter excluding normal PR updates is flagged",
			changedFiles: []string{".github/workflows/closed.yml"},
			wantFlagged:  []string{"closed.yml"},
			wantReason:   map[string]string{"closed.yml": "types filter [closed]"},
		},
		{
			name:         "non-workflow changes report nothing",
			changedFiles: []string{"main.go", "docs/README.md"},
			wantFlagged:  nil,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			findings := CheckPullRequestWorkflows(workflows, test.changedFiles, test.baseBranch)
			if len(findings) != len(test.wantFlagged) {
				t.Fatalf("findings = %+v, want flagged %v", findings, test.wantFlagged)
			}
			for i, finding := range findings {
				if finding.Workflow != test.wantFlagged[i] {
					t.Fatalf("finding %d workflow = %q, want %q", i, finding.Workflow, test.wantFlagged[i])
				}
				if want := test.wantReason[finding.Workflow]; want != "" && !strings.Contains(finding.Message(), want) {
					t.Fatalf("finding message = %q, want substring %q", finding.Message(), want)
				}
			}
		})
	}
}

func TestCheckPullRequestWorkflowsRealRepositoryFixtures(t *testing.T) {
	workflows, err := LoadWorkflows(filepath.Join(repoRoot, ".github/workflows"))
	if err != nil {
		t.Fatalf("LoadWorkflows: %v", err)
	}
	t.Run("push-only advisory workflow is flagged", func(t *testing.T) {
		findings := CheckPullRequestWorkflows(workflows, []string{".github/workflows/ci-go.yml"}, "main")
		if len(findings) != 1 || findings[0].Workflow != "ci-go.yml" {
			t.Fatalf("findings = %+v, want ci-go.yml flagged", findings)
		}
		if !strings.Contains(findings[0].Message(), "gh workflow run ci-go.yml") {
			t.Fatalf("message lacks manual run instruction: %q", findings[0].Message())
		}
	})
	t.Run("tag-only release workflow is not flagged", func(t *testing.T) {
		findings := CheckPullRequestWorkflows(workflows, []string{".github/workflows/release.yml"}, "main")
		if len(findings) != 0 {
			t.Fatalf("findings = %+v, want none for tag-only release workflow", findings)
		}
	})
	t.Run("scheduled workflow is not flagged", func(t *testing.T) {
		findings := CheckPullRequestWorkflows(workflows, []string{".github/workflows/rpc-drift.yml"}, "main")
		if len(findings) != 0 {
			t.Fatalf("findings = %+v, want none for scheduled workflow", findings)
		}
	})
}

func TestRunPRWorkflows(t *testing.T) {
	dir := t.TempDir()
	workflowsDir := filepath.Join(dir, "workflows")
	if err := os.MkdirAll(workflowsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workflowsDir, "push-only.yml"), []byte(`on:
  push:
    branches: [main]
    paths:
      - '.github/workflows/push-only.yml'
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(`{
  "workflows": ["push-only.yml"],
  "jobs": {"push-only.yml/check": {"skip": "fixture"}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(options{
		workflowDir:  workflowsDir,
		manifest:     manifestPath,
		prWorkflows:  true,
		changedFiles: ".github/workflows/push-only.yml",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run() = %d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "push-only.yml") ||
		!strings.Contains(stdout.String(), "no pull_request trigger") ||
		!strings.Contains(stdout.String(), "gh workflow run push-only.yml") {
		t.Fatalf("run() output = %q, want workflow reason and manual instruction", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run(options{
		workflowDir:  workflowsDir,
		manifest:     manifestPath,
		prWorkflows:  true,
		changedFiles: "README.md",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "will run on this pull request") {
		t.Fatalf("run() output = %q, want success message", stdout.String())
	}
}
