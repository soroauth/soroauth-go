package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// Budget is the committed pull-request runtime budget.
//
// Included names the PR workflows/jobs that count toward the critical path.
// Excluded names workflows that are intentionally outside the budget, with a
// reason; the reason is part of the committed contract so an exclusion cannot
// become silent. A workflow missing from both lists fails validation: every PR
// workflow must be classified.
//
// NoiseSlackSeconds is added to BudgetSeconds so ordinary runner jitter does
// not produce a failure; the enforced ceiling and remaining headroom are
// reported. Method records how the critical path is measured.
type Budget struct {
	Note              string            `json:"note,omitempty"`
	BudgetSeconds     int64             `json:"budget_seconds"`
	NoiseSlackSeconds int64             `json:"noise_slack_seconds"`
	Method            string            `json:"method"`
	Measurement       string            `json:"measurement"`
	Included          []string          `json:"included"`
	Excluded          map[string]string `json:"excluded"`
}

type run struct {
	Workflow   string
	Job        string
	StartedAt  time.Time
	EndedAt    time.Time
	Conclusion string
}

type jobDuration struct {
	Name    string `json:"name"`
	Seconds int64  `json:"seconds"`
}

type report struct {
	MeasuredAt        string        `json:"measured_at"`
	Method            string        `json:"method"`
	EarliestStart     string        `json:"earliest_start"`
	LatestCompletion  string        `json:"latest_completion"`
	BudgetSeconds     int64         `json:"budget_seconds"`
	NoiseSlackSeconds int64         `json:"noise_slack_seconds"`
	EnforcedBudgetSec int64         `json:"enforced_budget_seconds"`
	CriticalPathSec   int64         `json:"critical_path_seconds"`
	HeadroomSeconds   int64         `json:"headroom_seconds"`
	WithinBudget      bool          `json:"within_budget"`
	Included          []jobDuration `json:"included"`
	// Skipped names the included workflow/job pairs GitHub reported as
	// skipped. They held no runner, so they are left out of the span.
	Skipped  []string          `json:"skipped,omitempty"`
	Excluded map[string]string `json:"excluded"`
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cibudget", flag.ContinueOnError)
	fs.SetOutput(stderr)
	budgetPath := fs.String("budget", "testdata/ci/runtime-budget.json", "path to committed runtime budget")
	reportPath := fs.String("report", "", "path to JSON run report (array of workflow/job runs with started_at/completed_at)")
	outPath := fs.String("out", "", "write JSON report to this file")
	summaryPath := fs.String("summary", "", "write Markdown job summary to this file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b, err := loadBudget(*budgetPath)
	if err != nil {
		fmt.Fprintf(stderr, "cibudget: %v\n", err)
		return 2
	}
	if err := validateBudget(b); err != nil {
		fmt.Fprintf(stderr, "cibudget: %v\n", err)
		return 2
	}
	if *reportPath == "" {
		fmt.Fprintln(stdout, "cibudget: budget file valid")
		return 0
	}
	runs, err := loadRuns(*reportPath)
	if err != nil {
		fmt.Fprintf(stderr, "cibudget: %v\n", err)
		return 2
	}
	rep, err := evaluate(b, runs)
	if err != nil {
		fmt.Fprintf(stderr, "cibudget: %v\n", err)
		return 1
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "cibudget: %v\n", err)
		return 2
	}
	data = append(data, '\n')
	if *outPath != "" {
		if err := os.WriteFile(*outPath, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "cibudget: %v\n", err)
			return 2
		}
	}
	if *summaryPath != "" {
		if err := os.WriteFile(*summaryPath, []byte(renderSummary(rep)), 0o644); err != nil {
			fmt.Fprintf(stderr, "cibudget: %v\n", err)
			return 2
		}
	}
	if _, err := stdout.Write(data); err != nil {
		fmt.Fprintf(stderr, "cibudget: %v\n", err)
		return 2
	}
	if !rep.WithinBudget {
		fmt.Fprintf(stderr, "cibudget: critical path %ds exceeds budget %ds + noise slack %ds = %ds enforced by %ds\n",
			rep.CriticalPathSec, rep.BudgetSeconds, rep.NoiseSlackSeconds, rep.EnforcedBudgetSec, -rep.HeadroomSeconds)
		return 1
	}
	return 0
}

func loadBudget(path string) (Budget, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Budget{}, err
	}
	var b Budget
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return Budget{}, fmt.Errorf("parsing %s: %w", path, err)
	}
	return b, nil
}

func validateBudget(b Budget) error {
	if b.BudgetSeconds <= 0 {
		return errors.New("budget_seconds must be positive")
	}
	if b.NoiseSlackSeconds < 0 {
		return errors.New("noise_slack_seconds must not be negative")
	}
	if strings.TrimSpace(b.Method) == "" {
		return errors.New("method must state how the critical path is measured")
	}
	if strings.TrimSpace(b.Measurement) == "" {
		return errors.New("measurement must name the fresh measurement that set the budget")
	}
	if len(b.Included) == 0 {
		return errors.New("included must not be empty")
	}
	seen := map[string]string{}
	for _, name := range b.Included {
		name = strings.TrimSpace(name)
		if name == "" {
			return errors.New("included contains an empty name")
		}
		if prev, ok := seen[name]; ok {
			return fmt.Errorf("%s classified as both %s and included", name, prev)
		}
		seen[name] = "included"
	}
	for name, reason := range b.Excluded {
		name = strings.TrimSpace(name)
		if name == "" {
			return errors.New("excluded contains an empty name")
		}
		if strings.TrimSpace(reason) == "" {
			return fmt.Errorf("excluded %s has no reason", name)
		}
		if prev, ok := seen[name]; ok {
			return fmt.Errorf("%s classified as both %s and excluded", name, prev)
		}
		seen[name] = "excluded"
	}
	return nil
}

type runFile struct {
	Workflow    string `json:"workflow"`
	Job         string `json:"job"`
	StartedAt   string `json:"started_at"`
	CompletedAt string `json:"completed_at"`
	Conclusion  string `json:"conclusion"`
}

func loadRuns(path string) ([]run, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw []runFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	runs := make([]run, 0, len(raw))
	for i, r := range raw {
		if strings.TrimSpace(r.Workflow) == "" || strings.TrimSpace(r.Job) == "" {
			return nil, fmt.Errorf("run %d missing workflow/job", i)
		}
		start, err := time.Parse(time.RFC3339, r.StartedAt)
		if err != nil {
			return nil, fmt.Errorf("run %d started_at: %w", i, err)
		}
		end, err := time.Parse(time.RFC3339, r.CompletedAt)
		if err != nil {
			return nil, fmt.Errorf("run %d completed_at: %w", i, err)
		}
		// The order of the two timestamps is not checked here. GitHub
		// stamps a skipped job when it is evaluated and can record a
		// completed_at a second before its started_at, and a job of an
		// excluded workflow never enters the span at all; evaluate decides
		// which records count and refuses an inverted one only among those.
		runs = append(runs, run{
			Workflow: r.Workflow, Job: r.Job, StartedAt: start, EndedAt: end, Conclusion: r.Conclusion,
		})
	}
	return runs, nil
}

func evaluate(b Budget, runs []run) (report, error) {
	if err := validateBudget(b); err != nil {
		return report{}, err
	}
	includedSet := map[string]bool{}
	for _, n := range b.Included {
		includedSet[n] = true
	}
	for _, r := range runs {
		if includedSet[r.Workflow] {
			continue
		}
		if _, ok := b.Excluded[r.Workflow]; ok {
			continue
		}
		return report{}, fmt.Errorf("workflow %q is neither included nor explicitly excluded", r.Workflow)
	}
	seenIncluded := map[string]bool{}
	var includedRuns []run
	var skipped []string
	for _, r := range runs {
		if !includedSet[r.Workflow] {
			continue
		}
		seenIncluded[r.Workflow] = true
		// A skipped job ran no steps on any runner, so it is not part of
		// the time a contributor waits for. Its timestamps only record when
		// GitHub evaluated its condition, which can be after the last real
		// job finished, or inverted by a second.
		if r.Conclusion == "skipped" {
			skipped = append(skipped, r.Workflow+"/"+r.Job)
			continue
		}
		if r.EndedAt.Before(r.StartedAt) {
			return report{}, fmt.Errorf("included workflow %s job %s (conclusion %q) completed at %s, before it started at %s",
				r.Workflow, r.Job, r.Conclusion, r.EndedAt.UTC().Format(time.RFC3339), r.StartedAt.UTC().Format(time.RFC3339))
		}
		includedRuns = append(includedRuns, r)
	}
	sort.Strings(skipped)
	for _, name := range b.Included {
		if !seenIncluded[name] {
			return report{}, fmt.Errorf("included workflow %q has no run data", name)
		}
	}

	critical, earliest, latest, perJob := criticalPath(includedRuns)
	included := make([]jobDuration, 0, len(perJob))
	for name, sec := range perJob {
		included = append(included, jobDuration{Name: name, Seconds: sec})
	}
	sort.Slice(included, func(i, j int) bool {
		if included[i].Seconds != included[j].Seconds {
			return included[i].Seconds > included[j].Seconds
		}
		return included[i].Name < included[j].Name
	})
	enforced := b.BudgetSeconds + b.NoiseSlackSeconds
	rep := report{
		MeasuredAt:        time.Now().UTC().Format(time.RFC3339),
		Method:            b.Method,
		EarliestStart:     earliest.UTC().Format(time.RFC3339),
		LatestCompletion:  latest.UTC().Format(time.RFC3339),
		BudgetSeconds:     b.BudgetSeconds,
		NoiseSlackSeconds: b.NoiseSlackSeconds,
		EnforcedBudgetSec: enforced,
		CriticalPathSec:   critical,
		HeadroomSeconds:   enforced - critical,
		WithinBudget:      critical <= enforced,
		Included:          included,
		Skipped:           skipped,
		Excluded:          b.Excluded,
	}
	return rep, nil
}

// criticalPath computes the elapsed wall-clock span from the earliest included
// job start to the latest included job completion. It does not sum jobs or
// take the longest single job: a job that finishes early still overlaps one
// starting later, so the shared span is the elapsed CI time a contributor
// waits for. Per-job durations are reported alongside it for attribution.
func criticalPath(runs []run) (int64, time.Time, time.Time, map[string]int64) {
	var earliest, latest time.Time
	perJob := map[string]int64{}
	for _, r := range runs {
		if earliest.IsZero() || r.StartedAt.Before(earliest) {
			earliest = r.StartedAt
		}
		if latest.IsZero() || r.EndedAt.After(latest) {
			latest = r.EndedAt
		}
		d := int64(r.EndedAt.Sub(r.StartedAt).Seconds())
		if d < 0 {
			d = 0
		}
		key := r.Workflow + "/" + r.Job
		if d > perJob[key] {
			perJob[key] = d
		}
	}
	if earliest.IsZero() || latest.Before(earliest) {
		return 0, earliest, latest, perJob
	}
	return int64(latest.Sub(earliest).Seconds()), earliest, latest, perJob
}

func renderSummary(rep report) string {
	var b strings.Builder
	b.WriteString("## CI runtime budget\n\n")
	fmt.Fprintf(&b, "**Critical path:** %ds, from earliest included job start `%s` to latest included job completion `%s`.\n\n",
		rep.CriticalPathSec, rep.EarliestStart, rep.LatestCompletion)
	fmt.Fprintf(&b, "**Budget:** %ds + %ds noise slack = %ds enforced.\n\n",
		rep.BudgetSeconds, rep.NoiseSlackSeconds, rep.EnforcedBudgetSec)
	fmt.Fprintf(&b, "**Headroom:** %ds.\n\n", rep.HeadroomSeconds)
	if rep.WithinBudget {
		fmt.Fprintln(&b, "**Result:** within budget.")
	} else {
		fmt.Fprintf(&b, "**Result:** OVER budget by %ds.", -rep.HeadroomSeconds)
	}
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "**Method:** %s\n\n", rep.Method)
	b.WriteString("| workflow / job | seconds |\n| --- | ---: |\n")
	for _, job := range rep.Included {
		fmt.Fprintf(&b, "| `%s` | %d |\n", job.Name, job.Seconds)
	}
	if len(rep.Skipped) > 0 {
		fmt.Fprintf(&b, "\n**Skipped jobs, not measured:** %d (`%s`).\n", len(rep.Skipped), strings.Join(rep.Skipped, "`, `"))
	}
	return b.String()
}
