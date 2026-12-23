package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testBudget(budget, slack int64, included ...string) Budget {
	if len(included) == 0 {
		included = []string{"ci.yml"}
	}
	return Budget{
		BudgetSeconds:     budget,
		NoiseSlackSeconds: slack,
		Method:            "wall-clock span from earliest included job start to latest included job completion",
		Measurement:       "Test measurement: synthetic run on 2026-11-25",
		Included:          included,
		Excluded:          map[string]string{"fuzz.yml": "scheduled", "ci-go.yml": "path filtered advisory"},
	}
}

func TestValidateBudget(t *testing.T) {
	valid := testBudget(60, 10, "ci.yml")
	tests := []struct {
		name    string
		mutate  func(*Budget)
		wantErr string
	}{
		{name: "ok", mutate: func(*Budget) {}},
		{name: "no budget", mutate: func(b *Budget) { b.BudgetSeconds = 0 }, wantErr: "budget_seconds must be positive"},
		{name: "negative slack", mutate: func(b *Budget) { b.NoiseSlackSeconds = -1 }, wantErr: "noise_slack_seconds must not be negative"},
		{name: "missing method", mutate: func(b *Budget) { b.Method = " " }, wantErr: "method must state"},
		{name: "missing measurement", mutate: func(b *Budget) { b.Measurement = "" }, wantErr: "measurement must name"},
		{name: "no included", mutate: func(b *Budget) { b.Included = nil }, wantErr: "included must not be empty"},
		{name: "empty included", mutate: func(b *Budget) { b.Included = []string{""} }, wantErr: "included contains an empty name"},
		{name: "dup", mutate: func(b *Budget) { b.Included = []string{"ci.yml", "ci.yml"} }, wantErr: "classified as both"},
		{name: "excluded no reason", mutate: func(b *Budget) { b.Excluded["e2e.yml"] = "" }, wantErr: "has no reason"},
		{name: "both", mutate: func(b *Budget) { b.Excluded["ci.yml"] = "also listed" }, wantErr: "classified as both"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := valid
			b.Excluded = map[string]string{"fuzz.yml": "scheduled", "ci-go.yml": "path filtered advisory"}
			tt.mutate(&b)
			err := validateBudget(b)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err=%v want %q", err, tt.wantErr)
			}
		})
	}
}

func TestEvaluateCriticalPathAndBudget(t *testing.T) {
	b := testBudget(750, 50, "ci.yml", "security.yml")
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	runs := []run{
		{Workflow: "ci.yml", Job: "build", StartedAt: now, EndedAt: now.Add(500 * time.Second), Conclusion: "success"},
		{Workflow: "ci.yml", Job: "contracts", StartedAt: now.Add(50 * time.Second), EndedAt: now.Add(200 * time.Second), Conclusion: "success"},
		{Workflow: "security.yml", Job: "codeql", StartedAt: now.Add(300 * time.Second), EndedAt: now.Add(800 * time.Second), Conclusion: "success"},
		{Workflow: "fuzz.yml", Job: "fuzz", StartedAt: now.Add(-1000 * time.Second), EndedAt: now.Add(8000 * time.Second), Conclusion: "success"},
	}
	rep, err := evaluate(b, runs)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if rep.CriticalPathSec != 800 {
		t.Fatalf("critical=%d want 800 (span from ci start at 0s to security end at 800s)", rep.CriticalPathSec)
	}
	if rep.EarliestStart != now.Format(time.RFC3339) || rep.LatestCompletion != now.Add(800*time.Second).Format(time.RFC3339) {
		t.Fatalf("span endpoints = %s .. %s", rep.EarliestStart, rep.LatestCompletion)
	}
	if rep.BudgetSeconds != 750 || rep.NoiseSlackSeconds != 50 || rep.EnforcedBudgetSec != 800 {
		t.Fatalf("budget reporting = %+v", rep)
	}
	if rep.HeadroomSeconds != 0 || !rep.WithinBudget {
		t.Fatalf("headroom=%d within=%v, want 0 and true at enforced boundary", rep.HeadroomSeconds, rep.WithinBudget)
	}
	if rep.Method != b.Method {
		t.Fatalf("method=%q want %q", rep.Method, b.Method)
	}
	if len(rep.Excluded) != 2 {
		t.Fatalf("excluded=%v", rep.Excluded)
	}
}

func TestEvaluateFailsOverBudget(t *testing.T) {
	b := testBudget(100, 10)
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	rep, err := evaluate(b, []run{{Workflow: "ci.yml", Job: "build", StartedAt: now, EndedAt: now.Add(111 * time.Second), Conclusion: "success"}})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if rep.WithinBudget {
		t.Fatal("expected over budget")
	}
	if rep.EnforcedBudgetSec != 110 || rep.HeadroomSeconds != -1 {
		t.Fatalf("enforced=%d headroom=%d, want 110 and -1", rep.EnforcedBudgetSec, rep.HeadroomSeconds)
	}
}

func TestEvaluateIncludesNoiseSlackInEnforcedBudget(t *testing.T) {
	b := testBudget(100, 20)
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	rep, err := evaluate(b, []run{{Workflow: "ci.yml", Job: "build", StartedAt: now, EndedAt: now.Add(115 * time.Second), Conclusion: "success"}})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if !rep.WithinBudget || rep.HeadroomSeconds != 5 {
		t.Fatalf("within=%v headroom=%d, want true and 5", rep.WithinBudget, rep.HeadroomSeconds)
	}
	if rep.EnforcedBudgetSec != 120 {
		t.Fatalf("enforced=%d want 120", rep.EnforcedBudgetSec)
	}
}

func TestEvaluateRecordsFailedWorkflowRuns(t *testing.T) {
	b := testBudget(100, 0)
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	rep, err := evaluate(b, []run{{Workflow: "ci.yml", Job: "build", StartedAt: now, EndedAt: now.Add(25 * time.Second), Conclusion: "failure"}})
	if err != nil {
		t.Fatalf("failed run must still be measured and published: %v", err)
	}
	if rep.CriticalPathSec != 25 {
		t.Fatalf("critical=%d want 25", rep.CriticalPathSec)
	}
}

func TestEvaluateRejectsUnclassifiedWorkflow(t *testing.T) {
	b := testBudget(100, 0)
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	_, err := evaluate(b, []run{
		{Workflow: "ci.yml", Job: "build", StartedAt: now, EndedAt: now.Add(10 * time.Second), Conclusion: "success"},
		{Workflow: "mystery.yml", Job: "x", StartedAt: now, EndedAt: now.Add(1 * time.Second), Conclusion: "success"},
	})
	if err == nil || !strings.Contains(err.Error(), "neither included nor explicitly excluded") {
		t.Fatalf("err=%v", err)
	}
}

func TestEvaluateRequiresIncludedRunData(t *testing.T) {
	b := testBudget(100, 0, "ci.yml", "security.yml")
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	_, err := evaluate(b, []run{{Workflow: "ci.yml", Job: "build", StartedAt: now, EndedAt: now.Add(10 * time.Second), Conclusion: "success"}})
	if err == nil || !strings.Contains(err.Error(), "has no run data") {
		t.Fatalf("err=%v", err)
	}
}

func TestRunCLIValidationOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "budget.json")
	writeBudget(t, path, testBudget(60, 10))
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"-budget", path}, &out, &errBuf); code != 0 {
		t.Fatalf("code=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "valid") {
		t.Fatalf("out=%q", out.String())
	}
}

func TestRunCLIBudgetExceededWritesReportAndSummary(t *testing.T) {
	dir := t.TempDir()
	budgetPath := filepath.Join(dir, "budget.json")
	reportPath := filepath.Join(dir, "report.json")
	outPath := filepath.Join(dir, "out.json")
	summaryPath := filepath.Join(dir, "summary.md")
	writeBudget(t, budgetPath, testBudget(10, 5))
	os.WriteFile(reportPath, []byte(`[{"workflow":"ci.yml","job":"build","started_at":"2026-11-25T00:00:00Z","completed_at":"2026-11-25T00:00:20Z","conclusion":"success"}]`), 0o644)
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"-budget", budgetPath, "-report", reportPath, "-out", outPath, "-summary", summaryPath}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("code=%d err=%s out=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(errBuf.String(), "exceeds budget") || !strings.Contains(errBuf.String(), "noise slack") {
		t.Fatalf("err=%q", errBuf.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("over-budget report was not written: %v", err)
	}
	var rep report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.WithinBudget || rep.EnforcedBudgetSec != 15 || rep.HeadroomSeconds != -5 {
		t.Fatalf("report=%+v", rep)
	}
	summary, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("summary not written: %v", err)
	}
	for _, want := range []string{"Critical path:** 20s", "10s + 5s noise slack = 15s enforced", "Headroom:** -5s", "OVER budget by 5s"} {
		if !strings.Contains(string(summary), want) {
			t.Errorf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestSummaryReportsMethodAndHeadroom(t *testing.T) {
	b := testBudget(100, 25)
	now := time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)
	rep, err := evaluate(b, []run{{Workflow: "ci.yml", Job: "build", StartedAt: now, EndedAt: now.Add(40 * time.Second), Conclusion: "success"}})
	if err != nil {
		t.Fatal(err)
	}
	summary := renderSummary(rep)
	for _, want := range []string{
		"Critical path:** 40s",
		"earliest included job start `2026-11-25T00:00:00Z`",
		"latest included job completion `2026-11-25T00:00:40Z`",
		"100s + 25s noise slack = 125s enforced",
		"Headroom:** 85s",
		"within budget",
		rep.Method,
		"`ci.yml/build` | 40",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary missing %q:\n%s", want, summary)
		}
	}
}

func writeBudget(t *testing.T, path string, b Budget) {
	t.Helper()
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
