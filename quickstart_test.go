package soroauth_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/network"

	"github.com/soroauth/soroauth-go"
)

// TestQuickstartProducesASignedEntry runs the README's Quickstart program and
// checks what it prints. TestReadmeSnippetsMatchTheirSource keeps the README
// identical to that program, so the two together keep the Quickstart working.
func TestQuickstartProducesASignedEntry(t *testing.T) {
	cmd := exec.Command("go", "run", "./internal/readmesnippets/quickstart")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running the quickstart: %v\n%s", err, stderr.String())
	}

	entry, err := soroauth.DecodeAuthorizationEntry(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("the quickstart printed something that is not an entry: %v", err)
	}
	report, err := soroauth.VerifyEntry(entry, network.TestNetworkPassphrase)
	if err != nil {
		t.Fatalf("verifying the quickstart's entry: %v", err)
	}
	if !report.Verified() {
		t.Fatalf("the quickstart's entry does not verify:\n%+v", report)
	}
}
