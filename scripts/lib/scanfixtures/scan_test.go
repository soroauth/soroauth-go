package scanfixtures

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const checks = 12

var fixtureName = regexp.MustCompile(`^(\d\d)-(pos|neg)-[a-z0-9-]+$`)

type fixture struct {
	dir      string
	check    int
	positive bool
}

func fixtures(t *testing.T) []fixture {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var out []fixture
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		m := fixtureName.FindStringSubmatch(e.Name())
		if m == nil {
			t.Errorf("fixture directory %q is not named NN-pos-what or NN-neg-what", e.Name())
			continue
		}
		n := int(m[1][0]-'0')*10 + int(m[1][1]-'0')
		if n < 1 || n > checks {
			t.Errorf("fixture %s names check %d; the scanner has checks 1 to %d", e.Name(), n, checks)
			continue
		}
		out = append(out, fixture{dir: e.Name(), check: n, positive: m[2] == "pos"})
	}
	return out
}

// TestEveryCheckHasAPositiveAndANegativeFixture keeps the corpus complete: a
// check with no positive fixture is unproven, and one with no negative fixture
// could fire on everything and still pass.
func TestEveryCheckHasAPositiveAndANegativeFixture(t *testing.T) {
	pos, neg := map[int]bool{}, map[int]bool{}
	for _, f := range fixtures(t) {
		if f.positive {
			pos[f.check] = true
		} else {
			neg[f.check] = true
		}
	}
	for n := 1; n <= checks; n++ {
		if !pos[n] {
			t.Errorf("check %d has no positive fixture", n)
		}
		if !neg[n] {
			t.Errorf("check %d has no negative fixture", n)
		}
	}
}

type sarifLog struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []struct {
					ID      string `json:"id"`
					Default struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
		} `json:"results"`
	} `json:"runs"`
}

// TestEachCheckFiresOnItsFixtures scans every fixture in its own scratch
// repository. A positive fixture must produce a finding from its check, at the
// check's own severity; a negative fixture must produce none from it.
func TestEachCheckFiresOnItsFixtures(t *testing.T) {
	for _, tool := range []string{"bash", "git", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("the supply-chain scanner needs %s on PATH, and it is missing: %v", tool, err)
		}
	}
	scanner, err := filepath.Abs(filepath.Join("..", "..", "supply-chain-scan.sh"))
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range fixtures(t) {
		t.Run(f.dir, func(t *testing.T) {
			t.Parallel()
			log, _ := scan(t, scanner, f.dir)
			rule := fmt.Sprintf("SCS%03d", f.check)
			want := ""
			for _, r := range log.Runs[0].Tool.Driver.Rules {
				if r.ID == rule {
					want = r.Default.Level
				}
			}
			if want == "" {
				t.Fatalf("the scanner registers no rule %s", rule)
			}
			var hits []string
			severe := false
			for _, r := range log.Runs[0].Results {
				// The workflow injection check reports itself as skipped when
				// PyYAML is missing. That is the environment, not a finding
				// about the fixture.
				if r.RuleID == rule && !strings.Contains(r.Message.Text, "UNAVAILABLE") {
					hits = append(hits, r.Level+": "+r.Message.Text)
					severe = severe || r.Level == want
				}
			}
			switch {
			case f.positive && len(hits) == 0:
				t.Errorf("check %d reported clean on its positive fixture", f.check)
			case f.positive && !severe:
				t.Errorf("check %d fired below its %s severity: %v", f.check, want, hits)
			case !f.positive && len(hits) > 0:
				t.Errorf("check %d fired on its negative fixture: %v", f.check, hits)
			}
		})
	}
}

func scan(t *testing.T, scanner, dir string) (sarifLog, string) {
	t.Helper()
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	git("init", "-q")
	git("commit", "-q", "--allow-empty", "-m", "base")

	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if !strings.HasSuffix(rel, ".fixture") {
			t.Errorf("%s: fixture files must end in .fixture", path)
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		dst := filepath.Join(repo, strings.TrimSuffix(rel, ".fixture"))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		files = append(files, rel)
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("%s holds no fixture files", dir)
	}
	sort.Strings(files)
	git("add", "-A")
	git("commit", "-q", "-m", "fixture")

	out := filepath.Join(t.TempDir(), "scan.sarif")
	cmd := exec.Command("bash", scanner, "--sarif", out, "HEAD~1", "HEAD")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GITHUB_ACTIONS=1")
	text, err := cmd.CombinedOutput()
	if code := exitCode(err); code != 0 && code != 1 {
		t.Fatalf("scanner exited %d: %v\n%s", code, err, text)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("scanner wrote no SARIF: %v\n%s", err, text)
	}
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil || len(log.Runs) != 1 {
		t.Fatalf("unreadable SARIF (%v):\n%s", err, data)
	}
	t.Logf("%s:\n%s", dir, text)
	return log, string(text)
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}
