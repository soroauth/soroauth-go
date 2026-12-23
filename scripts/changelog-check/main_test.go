package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseGitLogKeepsCommitBodyTogether(t *testing.T) {
	output := strings.Join([]string{
		"abc123\x1ffeat: add feature\x1fBody mentions #42.\n\nA second paragraph.",
		"def456\x1ffix: repair feature\x1fFixes #43.",
		"",
	}, "\x1e")

	commits, err := parseGitLog(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(commits) != 2 {
		t.Fatalf("parsed %d commits, want 2", len(commits))
	}
	if commits[0].title != "feat: add feature" || !strings.Contains(commits[0].body, "A second paragraph.") {
		t.Fatalf("first commit was split or truncated: %+v", commits[0])
	}
	if !reflect.DeepEqual(commits[0].issues, []string{"42"}) {
		t.Errorf("first commit issues = %v, want [42]", commits[0].issues)
	}
}

func TestParseChangelogIssuesOnlyUsesUnreleasedSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "CHANGELOG.md")
	content := `# Changelog

## [Unreleased]

### Added
- New behavior (#42)

## [1.0.0]
- Previous behavior (#41)
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	issues, err := parseChangelogIssues(path)
	if err != nil {
		t.Fatal(err)
	}
	if !issues["42"] || issues["41"] {
		t.Fatalf("parsed issue set = %v, want only #42", issues)
	}
}

func TestParsePullRequestIssues(t *testing.T) {
	issues, err := parsePullRequestIssues([]byte(`{
		"pull_request": {
			"title": "Implement feature",
			"body": "Closes #400\nCloses #401"
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(issues, []string{"400", "401"}) {
		t.Fatalf("pull request issues = %v, want [400 401]", issues)
	}
}

func TestPullRequestIssuesIncludesBranchRefs(t *testing.T) {
	t.Setenv("GITHUB_EVENT_PATH", "")
	t.Setenv("GITHUB_HEAD_REF", "fix/issues-807-810-ci-supply-chain")
	t.Setenv("GITHUB_REF_NAME", "fix/issues-807-810-ci-supply-chain")

	issues, err := pullRequestIssues()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(issues, []string{"807", "810"}) {
		t.Fatalf("pull request issues = %v, want [807 810]", issues)
	}
}

func TestExtractIssuesKeepsOrderAndDeduplicates(t *testing.T) {
	// A commit may name several issues, in prose or as trailers, and the same
	// issue may appear twice. Order is kept so the failure message names the
	// first reference; duplicates do not repeat it.
	got := extractIssues("Closes #42\nAlso fixes #7, and #42 again.\nRefs #900")
	want := []string{"42", "7", "900"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("extractIssues = %v, want %v", got, want)
	}
}

func TestExtractIssuesFindsNothingInACommitWithNoReference(t *testing.T) {
	if got := extractIssues("feat: add a thing with no issue reference"); len(got) != 0 {
		t.Fatalf("extractIssues = %v, want none", got)
	}
}

func TestParseGitLogAcceptsSeveralAndNoReferences(t *testing.T) {
	output := strings.Join([]string{
		"abc123\x1ffeat: several\x1fCloses #12 and #34. Also #12.",
		"def456\x1ffix: none\x1fNo reference here.",
		"",
	}, "\x1e")

	commits, err := parseGitLog(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(commits) != 2 {
		t.Fatalf("parsed %d commits, want 2", len(commits))
	}
	if !reflect.DeepEqual(commits[0].issues, []string{"12", "34"}) {
		t.Errorf("first commit issues = %v, want [12 34]", commits[0].issues)
	}
	if len(commits[1].issues) != 0 {
		t.Errorf("second commit issues = %v, want none", commits[1].issues)
	}
}

func TestParseGitLogRejectsMalformedRecords(t *testing.T) {
	for _, record := range []string{
		"only-one-field",
		"\x1fmissing-hash\x1f",
		"hash\x1f\x1fbody",
	} {
		t.Run(record, func(t *testing.T) {
			if _, err := parseGitLog(record + "\x1e"); err == nil {
				t.Fatalf("parseGitLog(%q) returned no error", record)
			}
		})
	}
}

func TestParseChangelogIssuesWithoutBracketsAndMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "CHANGELOG.md")
	if err := os.WriteFile(path, []byte("## Unreleased\n- Work (#9)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	issues, err := parseChangelogIssues(path)
	if err != nil {
		t.Fatal(err)
	}
	if !issues["9"] {
		t.Fatalf("parsed issue set = %v, want #9", issues)
	}

	if _, err := parseChangelogIssues(filepath.Join(t.TempDir(), "missing.md")); err == nil {
		t.Fatal("parseChangelogIssues on a missing file returned no error")
	}
}

func TestParseChangelogIssuesReportsAScannerError(t *testing.T) {
	// A single line longer than bufio.Scanner's buffer is a read error, which
	// must surface rather than silently checking a partial changelog.
	path := filepath.Join(t.TempDir(), "CHANGELOG.md")
	line := "## [Unreleased]\n- " + strings.Repeat("x", 70*1024) + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseChangelogIssues(path); err == nil {
		t.Fatal("parseChangelogIssues on an over-long line returned no error")
	}
}

func TestParsePullRequestIssuesRejectsMalformedPayload(t *testing.T) {
	if _, err := parsePullRequestIssues([]byte("{not json")); err == nil {
		t.Fatal("parsePullRequestIssues accepted malformed JSON")
	}

	// A payload with no pull_request section is not an error; it names no
	// issues.
	issues, err := parsePullRequestIssues([]byte(`{"action":"opened"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 {
		t.Fatalf("issues = %v, want none", issues)
	}
}

func TestPullRequestIssuesReportsAnUnreadableOrMalformedEvent(t *testing.T) {
	t.Setenv("GITHUB_HEAD_REF", "")
	t.Setenv("GITHUB_REF_NAME", "")

	t.Run("missing file", func(t *testing.T) {
		t.Setenv("GITHUB_EVENT_PATH", filepath.Join(t.TempDir(), "missing.json"))
		if _, err := pullRequestIssues(); err == nil {
			t.Fatal("pullRequestIssues accepted a missing event file")
		}
	})

	t.Run("malformed payload", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "event.json")
		if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GITHUB_EVENT_PATH", path)
		if _, err := pullRequestIssues(); err == nil {
			t.Fatal("pullRequestIssues accepted a malformed event payload")
		}
	})
}

func TestComparisonBasePrecedence(t *testing.T) {
	t.Run("explicit base ref", func(t *testing.T) {
		t.Setenv("CHANGELOG_BASE_REF", "origin/main")
		got, err := comparisonBase()
		if err != nil || got != "origin/main" {
			t.Fatalf("comparisonBase = %q, %v; want origin/main, nil", got, err)
		}
	})

	t.Run("pull request base", func(t *testing.T) {
		t.Setenv("CHANGELOG_BASE_REF", "")
		t.Setenv("GITHUB_BASE_REF", "main")
		got, err := comparisonBase()
		if err != nil || got != "origin/main" {
			t.Fatalf("comparisonBase = %q, %v; want origin/main, nil", got, err)
		}
	})

	t.Run("push base", func(t *testing.T) {
		t.Setenv("CHANGELOG_BASE_REF", "")
		t.Setenv("GITHUB_BASE_REF", "")
		t.Setenv("GITHUB_EVENT_BEFORE", "abc123")
		got, err := comparisonBase()
		if err != nil || got != "abc123" {
			t.Fatalf("comparisonBase = %q, %v; want abc123, nil", got, err)
		}
	})

	t.Run("push without a prior commit", func(t *testing.T) {
		t.Setenv("CHANGELOG_BASE_REF", "")
		t.Setenv("GITHUB_BASE_REF", "")
		t.Setenv("GITHUB_EVENT_BEFORE", strings.Repeat("0", 40))
		if _, err := comparisonBase(); err == nil {
			t.Fatal("comparisonBase accepted a push event with no prior commit")
		}
	})

	t.Run("no reference at all", func(t *testing.T) {
		t.Setenv("CHANGELOG_BASE_REF", "")
		t.Setenv("GITHUB_BASE_REF", "")
		t.Setenv("GITHUB_EVENT_BEFORE", "")
		t.Chdir(t.TempDir()) // not a repository
		if _, err := comparisonBase(); err == nil {
			t.Fatal("comparisonBase found a base reference outside a repository")
		}
	})
}

func TestRunRejectsTheWrongArgumentCount(t *testing.T) {
	for _, args := range [][]string{nil, {"one", "two"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%v) = %d, want 2", args, code)
		}
		if !strings.Contains(stderr.String(), "usage:") {
			t.Errorf("stderr = %q, want a usage line", stderr.String())
		}
	}
}

func TestRunFailsOnAMissingChangelog(t *testing.T) {
	repo, base := newTestRepo(t)
	t.Chdir(repo)
	t.Setenv("CHANGELOG_BASE_REF", base)

	var stdout, stderr bytes.Buffer
	if code := run([]string{filepath.Join(repo, "missing.md")}, &stdout, &stderr); code != 1 {
		t.Fatalf("run = %d, want 1; stderr = %s", code, stderr.String())
	}
}

// newTestRepo builds a temporary git repository with a base commit, so run can
// exercise the real git plumbing without touching the caller's checkout. It
// returns the directory and the base commit's hash.
func newTestRepo(t *testing.T) (dir, base string) {
	t.Helper()
	dir = t.TempDir()
	gitIn(t, dir, "init", "--quiet")
	gitIn(t, dir, "commit", "--quiet", "--allow-empty", "-m", "chore: base")
	return dir, gitOutput(t, dir, "rev-parse", "HEAD")
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	_ = gitOutput(t, dir, args...)
}

func gitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = dir
	command.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=changelog-test",
		"GIT_AUTHOR_EMAIL=changelog-test@example.com",
		"GIT_COMMITTER_NAME=changelog-test",
		"GIT_COMMITTER_EMAIL=changelog-test@example.com",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}

func TestRunEndToEnd(t *testing.T) {
	repo, base := newTestRepo(t)
	t.Chdir(repo)

	gitIn(t, repo, "commit", "--quiet", "--allow-empty", "-m", "feat: one entry named in the changelog (#42)")
	gitIn(t, repo, "commit", "--quiet", "--allow-empty",
		"-m", "fix: several references (#42, #43)", "-m", "The body names #42 again and prose #7 too.")
	gitIn(t, repo, "commit", "--quiet", "--allow-empty", "-m", "fix: no reference in the commit at all")

	// The PR body supplies the reference the third commit lacks, which is the
	// fallback this gate depends on.
	event := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(event, []byte(`{"pull_request":{"title":"fix","body":"Closes #44"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	changelog := filepath.Join(t.TempDir(), "CHANGELOG.md")
	writeChangelog := func(issues ...string) {
		t.Helper()
		var body strings.Builder
		body.WriteString("# Changelog\n\n## [Unreleased]\n")
		for _, issue := range issues {
			body.WriteString("- work (#" + issue + ")\n")
		}
		body.WriteString("\n## [1.0.0]\n- old (#1)\n")
		if err := os.WriteFile(changelog, []byte(body.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("CHANGELOG_BASE_REF", base)
	t.Setenv("GITHUB_EVENT_PATH", event)
	t.Setenv("GITHUB_HEAD_REF", "")
	t.Setenv("GITHUB_REF_NAME", "")

	t.Run("every commit has a matching entry", func(t *testing.T) {
		writeChangelog("42", "43", "44")
		var stdout, stderr bytes.Buffer
		if code := run([]string{changelog}, &stdout, &stderr); code != 0 {
			t.Fatalf("run = %d, want 0; stderr = %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "CHANGELOG consistency check passed") {
			t.Errorf("stdout = %q, want the pass line", stdout.String())
		}
	})

	t.Run("a commit without a matching entry fails", func(t *testing.T) {
		writeChangelog("42", "43") // #44 is missing
		var stdout, stderr bytes.Buffer
		if code := run([]string{changelog}, &stdout, &stderr); code != 1 {
			t.Fatalf("run = %d, want 1; stderr = %s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "fix: no reference in the commit at all") {
			t.Errorf("stderr = %q, want the unreferenced commit named", stderr.String())
		}
	})
}

func TestFilterFeatFixShortHashAndIntersects(t *testing.T) {
	filtered := filterFeatFix([]commit{
		{title: "feat: a"},
		{title: "Fix: b"},
		{title: "docs: c"},
		{title: "test: d"},
	})
	if len(filtered) != 2 {
		t.Fatalf("filterFeatFix kept %d commits, want 2", len(filtered))
	}

	if got := shortHash("abcdef1234567890"); got != "abcdef123456" {
		t.Errorf("shortHash = %q, want abcdef123456", got)
	}
	if got := shortHash("short"); got != "short" {
		t.Errorf("shortHash(%q) = %q, want it unchanged", "short", got)
	}

	if !intersects([]string{"1", "42"}, map[string]bool{"42": true}) {
		t.Error("intersects missed a shared issue")
	}
	if intersects([]string{"1"}, map[string]bool{"42": true}) {
		t.Error("intersects reported a match it does not have")
	}
}
