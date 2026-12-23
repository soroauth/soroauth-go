package scanfixtures

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// cleanCheck1 is the line check 1 prints when it found nothing. It must never
// appear when the helper that does the finding did not run.
const cleanCheck1 = "ok     no JS/TS file has code after its export"

// TestCheck1FailsClosedWhenItsHelperCannotRun moves trailing_code.py aside, makes
// it unreadable, and makes it crash, and scans the check's own fixtures with
// each. Check 1 used to discard the helper's stderr and exit status, so all
// three read as "no finding" and printed cleanCheck1 over a diff with a planted
// payload in it. Each must instead be a visible finding that carries the
// helper's own error text.
func TestCheck1FailsClosedWhenItsHelperCannotRun(t *testing.T) {
	for _, tool := range []string{"bash", "git", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("the supply-chain scanner needs %s on PATH, and it is missing: %v", tool, err)
		}
	}

	cases := []struct {
		name     string
		sabotage func(t *testing.T, helper string)
		want     string // must appear in the finding: the helper's own words
	}{
		{
			name: "missing",
			sabotage: func(t *testing.T, helper string) {
				if err := os.Rename(helper, helper+".aside"); err != nil {
					t.Fatal(err)
				}
			},
			want: "No such file or directory",
		},
		{
			name: "unreadable",
			sabotage: func(t *testing.T, helper string) {
				if runtime.GOOS == "windows" || os.Geteuid() == 0 {
					t.Skip("file mode bits do not stop this user from reading the helper")
				}
				if err := os.Chmod(helper, 0); err != nil {
					t.Fatal(err)
				}
			},
			want: "Permission denied",
		},
		{
			name: "erroring",
			sabotage: func(t *testing.T, helper string) {
				if err := os.WriteFile(helper, []byte("raise RuntimeError('trailing_code helper exploded')\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			want: "RuntimeError: trailing_code helper exploded",
		},
	}

	for _, c := range cases {
		for _, fixture := range []string{"01-pos-trailing-export", "01-neg-multiline-export"} {
			t.Run(c.name+"/"+fixture, func(t *testing.T) {
				t.Parallel()
				scanner := scannerCopy(t)
				c.sabotage(t, filepath.Join(filepath.Dir(scanner), "lib", "trailing_code.py"))

				log, text := scan(t, scanner, fixture)
				if strings.Contains(text, cleanCheck1) {
					t.Errorf("check 1 reported clean although its helper did not run:\n%s", text)
				}
				var found bool
				for _, r := range log.Runs[0].Results {
					if r.RuleID != "SCS001" {
						continue
					}
					if r.Level != "warning" && r.Level != "error" {
						t.Errorf("check 1 reported an unrunnable helper at level %q, want warning or error", r.Level)
					}
					if !strings.Contains(r.Message.Text, "UNAVAILABLE") {
						t.Errorf("check 1 finding does not say the check was unavailable: %q", r.Message.Text)
					}
					if !strings.Contains(r.Message.Text, c.want) {
						t.Errorf("check 1 finding drops the helper's error text %q: %q", c.want, r.Message.Text)
					}
					found = true
				}
				if !found {
					t.Errorf("check 1 produced no finding although its helper did not run:\n%s", text)
				}
			})
		}
	}
}

// scannerCopy copies supply-chain-scan.sh and its Python helpers into a
// scratch directory with the same layout, so a test can break one helper
// without touching the repository's own copy.
func scannerCopy(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..")
	dst := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dst, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	copyFile := func(from, to string) {
		t.Helper()
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyFile(filepath.Join(src, "supply-chain-scan.sh"), filepath.Join(dst, "supply-chain-scan.sh"))
	helpers, err := filepath.Glob(filepath.Join(src, "lib", "*.py"))
	if err != nil {
		t.Fatal(err)
	}
	if len(helpers) == 0 {
		t.Fatal("found no scanner helpers under scripts/lib")
	}
	for _, h := range helpers {
		copyFile(h, filepath.Join(dst, "lib", filepath.Base(h)))
	}
	return filepath.Join(dst, "supply-chain-scan.sh")
}
