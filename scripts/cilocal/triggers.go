package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// EventTrigger is the subset of one `on:` event's configuration needed to
// decide whether a pull request will run the workflow. Empty slices mean the
// event has no filter of that kind.
type EventTrigger struct {
	Paths          []string
	PathsIgnore    []string
	Branches       []string
	BranchesIgnore []string
	Tags           []string
	TagsIgnore     []string
	Types          []string
}

// Triggers is the parsed `on:` block of a workflow.
type Triggers struct {
	Events map[string]EventTrigger
}

// PRWorkflowFinding explains why an edited workflow will not run on the pull
// request that edits it.
type PRWorkflowFinding struct {
	Workflow string
	Reason   string
	Manual   string
}

// Message renders the finding for logs and pull-request annotations.
func (f PRWorkflowFinding) Message() string {
	if f.Manual == "" {
		return fmt.Sprintf("workflow %s will not run on this pull request: %s", f.Workflow, f.Reason)
	}
	return fmt.Sprintf("workflow %s will not run on this pull request: %s. %s", f.Workflow, f.Reason, f.Manual)
}

type stringList []string

func (l *stringList) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" || node.Value == "" {
			return nil
		}
		*l = []string{node.Value}
		return nil
	case yaml.SequenceNode:
		var values []string
		if err := node.Decode(&values); err != nil {
			return err
		}
		*l = values
		return nil
	default:
		return fmt.Errorf("expected a string or list of strings, got YAML kind %d", node.Kind)
	}
}

type eventDoc struct {
	Paths          stringList `yaml:"paths"`
	PathsIgnore    stringList `yaml:"paths-ignore"`
	Branches       stringList `yaml:"branches"`
	BranchesIgnore stringList `yaml:"branches-ignore"`
	Tags           stringList `yaml:"tags"`
	TagsIgnore     stringList `yaml:"tags-ignore"`
	Types          stringList `yaml:"types"`
}

func parseTriggers(file string, node yaml.Node) (Triggers, error) {
	triggers := Triggers{Events: map[string]EventTrigger{}}
	add := func(name string, event EventTrigger) error {
		name = strings.TrimSpace(name)
		if name == "" {
			return fmt.Errorf("%s: empty event name in on:", file)
		}
		triggers.Events[name] = event
		return nil
	}
	switch node.Kind {
	case 0:
		return triggers, nil
	case yaml.ScalarNode:
		if err := add(node.Value, EventTrigger{}); err != nil {
			return Triggers{}, err
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if item.Kind != yaml.ScalarNode {
				return Triggers{}, fmt.Errorf("%s: on: list entries must be event names", file)
			}
			if err := add(item.Value, EventTrigger{}); err != nil {
				return Triggers{}, err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			name := node.Content[i].Value
			value := node.Content[i+1]
			var event EventTrigger
			switch value.Kind {
			case yaml.ScalarNode:
				if value.Tag != "!!null" && value.Value != "" {
					return Triggers{}, fmt.Errorf("%s: on.%s: expected a mapping of event options", file, name)
				}
			case yaml.MappingNode:
				var doc eventDoc
				if err := value.Decode(&doc); err != nil {
					return Triggers{}, fmt.Errorf("%s: on.%s: %w", file, name, err)
				}
				event = EventTrigger{
					Paths:          []string(doc.Paths),
					PathsIgnore:    []string(doc.PathsIgnore),
					Branches:       []string(doc.Branches),
					BranchesIgnore: []string(doc.BranchesIgnore),
					Tags:           []string(doc.Tags),
					TagsIgnore:     []string(doc.TagsIgnore),
					Types:          []string(doc.Types),
				}
			case yaml.SequenceNode:
				// Events such as schedule take a list of option mappings; the
				// options do not affect whether a pull request runs them.
			default:
				return Triggers{}, fmt.Errorf("%s: on.%s: expected a mapping of event options", file, name)
			}
			if err := add(name, event); err != nil {
				return Triggers{}, err
			}
		}
	default:
		return Triggers{}, fmt.Errorf("%s: on: expected an event name, list or mapping", file)
	}
	return triggers, nil
}

func (t Triggers) names() []string {
	names := make([]string, 0, len(t.Events))
	for name := range t.Events {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// CheckPullRequestWorkflows reports edited workflow files that the pull
// request's own trigger and path filters prevent from running. Workflows that
// run on a tag, release or schedule are not reported, even when they also run
// on a push to main.
func CheckPullRequestWorkflows(workflows []Workflow, changedFiles []string, baseBranch string) []PRWorkflowFinding {
	normalized := make([]string, 0, len(changedFiles))
	for _, file := range changedFiles {
		file = filepath.ToSlash(strings.TrimSpace(file))
		file = strings.TrimPrefix(file, "./")
		if file != "" {
			normalized = append(normalized, file)
		}
	}
	edited := map[string]bool{}
	for _, file := range normalized {
		if strings.HasPrefix(file, ".github/workflows/") {
			edited[strings.TrimPrefix(file, ".github/workflows/")] = true
		}
	}

	var findings []PRWorkflowFinding
	for _, wf := range workflows {
		if !edited[wf.File] {
			continue
		}
		runsOnPR, reason := wf.Triggers.willRunOnPullRequest(normalized, baseBranch)
		if runsOnPR {
			continue
		}
		if reason == "" {
			continue
		}
		findings = append(findings, PRWorkflowFinding{
			Workflow: wf.File,
			Reason:   reason,
			Manual:   wf.Triggers.manualInstruction(wf.File),
		})
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Workflow < findings[j].Workflow })
	return findings
}

func (t Triggers) willRunOnPullRequest(changedFiles []string, baseBranch string) (bool, string) {
	prEvents := []string{}
	for _, name := range t.names() {
		if name == "pull_request" || name == "pull_request_target" {
			prEvents = append(prEvents, name)
		}
	}
	if len(prEvents) > 0 {
		var reasons []string
		for _, name := range prEvents {
			event := t.Events[name]
			ok, reason := event.matchesPullRequest(changedFiles, baseBranch)
			if ok {
				return true, ""
			}
			reasons = append(reasons, name+": "+reason)
		}
		return false, strings.Join(reasons, "; ")
	}

	if t.onlyLegitimateNonPREvents() {
		return true, ""
	}
	descriptions := make([]string, 0, len(t.Events))
	for _, name := range t.names() {
		descriptions = append(descriptions, describeEvent(name, t.Events[name]))
	}
	if len(descriptions) == 0 {
		return false, "workflow has no triggers"
	}
	return false, "no pull_request trigger; workflow only runs on " + strings.Join(descriptions, "; ")
}

func (t Triggers) onlyLegitimateNonPREvents() bool {
	if len(t.Events) == 0 {
		return false
	}
	scheduledOrTagged := false
	for name, event := range t.Events {
		switch name {
		case "schedule", "release", "workflow_call", "workflow_run", "issue_comment":
			scheduledOrTagged = true
		case "workflow_dispatch":
			continue
		case "push":
			if len(event.Tags) > 0 && len(event.Branches) == 0 {
				scheduledOrTagged = true
			}
		default:
			return false
		}
	}
	return scheduledOrTagged
}

func (t Triggers) manualInstruction(file string) string {
	if _, ok := t.Events["workflow_dispatch"]; ok {
		return fmt.Sprintf("run it by hand with: gh workflow run %s --ref <branch>", file)
	}
	return "it has no workflow_dispatch trigger; add one or validate the edit on a pull/push ref that matches its trigger"
}

func (e EventTrigger) matchesPullRequest(changedFiles []string, baseBranch string) (bool, string) {
	if len(e.Types) > 0 && !matchesAnyAllowedPRType(e.Types) {
		return false, fmt.Sprintf("types filter [%s] does not include opened, synchronize, reopened or ready_for_review", strings.Join(e.Types, ", "))
	}
	if baseBranch != "" {
		if len(e.Branches) > 0 && !matchOrderedPatterns(e.Branches, baseBranch) {
			return false, fmt.Sprintf("branches filter [%s] does not match base branch %q", strings.Join(e.Branches, ", "), baseBranch)
		}
		if len(e.BranchesIgnore) > 0 && matchOrderedPatterns(e.BranchesIgnore, baseBranch) {
			return false, fmt.Sprintf("branches-ignore filter [%s] excludes base branch %q", strings.Join(e.BranchesIgnore, ", "), baseBranch)
		}
	}
	if len(e.Paths) > 0 {
		match := false
		for _, file := range changedFiles {
			if matchOrderedPatterns(e.Paths, file) {
				match = true
				break
			}
		}
		if !match {
			return false, fmt.Sprintf("paths filter [%s] does not match any changed file", strings.Join(e.Paths, ", "))
		}
	}
	if len(e.PathsIgnore) > 0 && len(changedFiles) > 0 {
		unignored := false
		for _, file := range changedFiles {
			if !matchOrderedPatterns(e.PathsIgnore, file) {
				unignored = true
				break
			}
		}
		if !unignored {
			return false, fmt.Sprintf("paths-ignore filter [%s] excludes every changed file", strings.Join(e.PathsIgnore, ", "))
		}
	}
	return true, ""
}

func matchesAnyAllowedPRType(types []string) bool {
	allowed := map[string]bool{"opened": true, "synchronize": true, "reopened": true, "ready_for_review": true}
	for _, typ := range types {
		if allowed[strings.TrimSpace(typ)] {
			return true
		}
	}
	return false
}

func describeEvent(name string, event EventTrigger) string {
	var filters []string
	add := func(label string, values []string) {
		if len(values) > 0 {
			filters = append(filters, label+": "+strings.Join(values, ", "))
		}
	}
	add("branches", event.Branches)
	add("branches-ignore", event.BranchesIgnore)
	add("tags", event.Tags)
	add("tags-ignore", event.TagsIgnore)
	add("paths", event.Paths)
	add("paths-ignore", event.PathsIgnore)
	add("types", event.Types)
	if len(filters) == 0 {
		return name
	}
	return name + " (" + strings.Join(filters, "; ") + ")"
}

func matchOrderedPatterns(patterns []string, value string) bool {
	matched := false
	for _, raw := range patterns {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			continue
		}
		negated := strings.HasPrefix(pattern, "!")
		if negated {
			pattern = strings.TrimPrefix(pattern, "!")
		}
		if pathMatchesPattern(pattern, value) {
			matched = !negated
		}
	}
	return matched
}

// pathMatchesPattern implements the GitHub Actions path-filter glob syntax:
// `*` matches within a path segment, `**` matches across segments (including
// none when followed by `/`), `?` matches one non-slash character, and
// character classes are supported.
func pathMatchesPattern(pattern, value string) bool {
	pattern = strings.TrimPrefix(strings.ReplaceAll(pattern, "\\", "/"), "./")
	value = strings.TrimPrefix(strings.ReplaceAll(value, "\\", "/"), "./")
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				i++
				if i+1 < len(pattern) && pattern[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			end := strings.IndexByte(pattern[i+1:], ']')
			if end < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := pattern[i+1 : i+1+end]
			class = strings.ReplaceAll(class, `\`, `\\`)
			if strings.HasPrefix(class, "!") {
				class = "^" + strings.TrimPrefix(class, "!")
			}
			b.WriteString("[" + class + "]")
			i += end + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(value)
}

func splitChangedFiles(raw string) []string {
	var files []string
	for _, item := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' }) {
		item = strings.TrimSpace(item)
		if item != "" {
			files = append(files, item)
		}
	}
	return files
}

func changedFilesFromGit(base string) ([]string, error) {
	base = strings.TrimSpace(base)
	if base == "" {
		base = "origin/main"
	}
	cmd := exec.Command("git", "diff", "--name-only", "--diff-filter=ACMR", base+"...HEAD")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("list files changed from %s: %w: %s", base, err, strings.TrimSpace(string(output)))
	}
	var files []string
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files, nil
}
