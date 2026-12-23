package doccheck

import (
	"fmt"
	"strings"
	"testing"
)

func validateCostReportWorkflow(text string) error {
	for _, want := range []string{
		"workflows: [ci]",
		"github.event.workflow_run.event == 'pull_request'",
		"| select(. != null",
		".status == \"completed\"",
		"jq -s 'add // []' jobs-parts.json",
		"report.json",
		"budget-summary.md",
		"measured-workflows.json",
		"ci-runtime-history",
		"git worktree add",
		"push origin HEAD:refs/heads/ci-runtime-history",
		`rel="history/${measured_day}/${CI_RUN_ID}-attempt-${CI_RUN_ATTEMPT}.json"`,
		`if [[ "$pushed" -ne 1 ]]`,
		"Enforce runtime budget",
	} {
		if !strings.Contains(text, want) {
			return fmt.Errorf("cost-report.yml is missing %q", want)
		}
	}
	if strings.Contains(text, "| select($run != null") {
		return fmt.Errorf("cost-report.yml selects the original runs array instead of the chosen run; emit the chosen run into select")
	}
	return nil
}

func TestCostReportMeasuresAndPublishesHistory(t *testing.T) {
	workflow := readRepoFile(t, ".github", "workflows", "cost-report.yml")
	if err := validateCostReportWorkflow(workflow); err != nil {
		t.Fatal(err)
	}
}

func TestCostReportValidationRejectsEmittedRunsArray(t *testing.T) {
	workflow := readRepoFile(t, ".github", "workflows", "cost-report.yml")
	mutated := strings.Replace(workflow, "| select(. != null", "| select($run != null", 1)
	if mutated == workflow {
		t.Fatal("mutation did not match the run-selection jq")
	}
	if err := validateCostReportWorkflow(mutated); err == nil {
		t.Fatal("expected the broken run-selection expression to be rejected")
	}
}
