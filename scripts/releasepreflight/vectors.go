package main

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

type commandRunner interface {
	Run(ctx context.Context, dir, name string, args ...string) (string, error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, dir, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func regenerateGoldenVectors(ctx context.Context, root string, runner commandRunner) error {
	genDir := filepath.Join(root, "testdata", "gen")
	steps := []struct {
		name string
		args []string
	}{
		{name: "npm", args: []string{"ci"}},
		{name: "node", args: []string{"gen.mjs"}},
		{name: "node", args: []string{"gen-passkey.mjs"}},
	}
	for _, step := range steps {
		output, err := runner.Run(ctx, genDir, step.name, step.args...)
		if err != nil {
			detail := strings.TrimSpace(output)
			if detail != "" {
				return fmt.Errorf("golden vectors: regenerate with %s %s: %w: %s", step.name, strings.Join(step.args, " "), err, detail)
			}
			return fmt.Errorf("golden vectors: regenerate with %s %s: %w", step.name, strings.Join(step.args, " "), err)
		}
	}

	diffOutput, err := runner.Run(ctx, root, "git", "diff", "--exit-code", "--", "testdata/vectors", "testdata/frozen")
	if err != nil {
		changed := changedVectorPaths(diffOutput)
		if changed == "" {
			return fmt.Errorf("golden vectors: git diff failed: %w: %s", err, strings.TrimSpace(diffOutput))
		}
		return fmt.Errorf("golden vectors: committed vectors differ from freshly regenerated output (%s); never edit a golden vector by hand: %w", changed, err)
	}
	statusOutput, err := runner.Run(ctx, root, "git", "status", "--porcelain", "--", "testdata/vectors", "testdata/frozen")
	if err != nil {
		return fmt.Errorf("golden vectors: git status failed: %w: %s", err, strings.TrimSpace(statusOutput))
	}
	if strings.TrimSpace(statusOutput) != "" {
		return fmt.Errorf("golden vectors: regeneration left changed or untracked files: %s", strings.TrimSpace(statusOutput))
	}
	return nil
}

func changedVectorPaths(diffOutput string) string {
	seen := make(map[string]bool)
	var paths []string
	for _, line := range strings.Split(diffOutput, "\n") {
		if !strings.HasPrefix(line, "+++ b/") {
			continue
		}
		path := strings.TrimSpace(strings.TrimPrefix(line, "+++ b/"))
		if path == "" || path == "/dev/null" || seen[path] {
			continue
		}
		seen[path] = true
		paths = append(paths, path)
	}
	if len(paths) == 0 {
		return ""
	}
	return strings.Join(paths, ", ")
}
