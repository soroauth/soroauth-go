package conformanceexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/soroauth/soroauth-go/conformance"
)

const (
	implEnv = "SOROAUTH_CONFORMANCE_IMPL"
	cases   = "../../testdata/conformance/cases.json"
	vectors = "../../testdata/vectors"
)

// actAsImplementation makes this test binary an external implementation, so the
// subprocess contract is exercised for real without building another program.
func TestMain(m *testing.M) {
	mode := os.Getenv(implEnv)
	if mode == "" {
		os.Exit(m.Run())
	}
	var out bytes.Buffer
	if err := conformance.Answer(os.Stdin, &out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	switch mode {
	case "good":
		_, _ = io.Copy(os.Stdout, &out)
	case "wrong-bytes":
		// An implementation that hashes to the wrong digest.
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			var r conformance.Result
			_ = json.Unmarshal([]byte(line), &r)
			if r.PayloadHex != "" {
				r.PayloadHex = strings.Repeat("0", len(r.PayloadHex))
			}
			_ = json.NewEncoder(os.Stdout).Encode(r)
		}
	case "noisy":
		// Right answers, broken protocol: junk, a stranger and a repeat.
		first, _, _ := strings.Cut(out.String(), "\n")
		fmt.Printf("not json\n{\"id\":\"nobody\",\"ok\":true}\n%s%s\n", out.String(), first)
	case "crash":
		os.Exit(3)
	case "hang":
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}

func runImpl(t *testing.T, mode string, timeout time.Duration) conformance.Report {
	t.Helper()
	f, err := conformance.Load(cases)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(implEnv, mode)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	report, err := Run(ctx, f, vectors, []string{os.Args[0]}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestRunExternalPassesACorrectImplementation(t *testing.T) {
	report := runImpl(t, "good", time.Minute)
	if !report.Pass || report.Failed != 0 || report.Passed != report.Total || report.Total == 0 {
		t.Fatalf("report = %+v", report)
	}
}

func TestRunExternalFailsADeliberatelyWrongImplementation(t *testing.T) {
	report := runImpl(t, "wrong-bytes", time.Minute)
	if report.Pass || report.Failed == 0 {
		t.Fatalf("a wrong implementation passed: %+v", report)
	}
	for _, c := range report.Cases {
		if c.Status == conformance.StatusFail && !strings.Contains(c.Reason, "payload_hex mismatch") {
			t.Errorf("case %s failed for the wrong reason: %s", c.ID, c.Reason)
		}
	}
}

func TestRunExternalFailsProtocolViolations(t *testing.T) {
	report := runImpl(t, "noisy", time.Minute)
	if report.Pass || len(report.ProtocolErrors) != 2 || report.Failed != 1 {
		t.Fatalf("report = %+v", report)
	}
}

func TestRunExternalFailsACrashAndAHang(t *testing.T) {
	for mode, timeout := range map[string]time.Duration{"crash": time.Minute, "hang": 500 * time.Millisecond, "silent": time.Minute} {
		report := runImpl(t, mode, timeout)
		if report.Pass || report.Passed != 0 {
			t.Errorf("%s: report = %+v", mode, report)
		}
	}
}

func TestRunExternalRefusesAMissingProgram(t *testing.T) {
	f := &conformance.File{SchemaVersion: conformance.SchemaVersion}
	for _, argv := range [][]string{nil, {"./no-such-program"}} {
		if _, err := Run(context.Background(), f, ".", argv, io.Discard); err == nil {
			t.Errorf("argv %v: want an error", argv)
		}
	}
}
