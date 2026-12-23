package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// sourceAccountEntry is an entry the transaction's source account authorizes:
// it has no payload and no signature node, so every envelope report has to say
// so rather than skip it.
func sourceAccountEntry(root xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizationEntry {
	return xdr.SorobanAuthorizationEntry{
		Credentials:    xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: root,
	}
}

// mixedEnvelope is a payment followed by an invoke call carrying one
// source-account entry and one unsigned V2 entry, so the reports must give
// operation 1 and entry indexes 0 and 1.
func mixedEnvelope(t *testing.T) (string, vectorFile) {
	t.Helper()
	v := loadVector(t, "v2_single_testnet")
	var entry xdr.SorobanAuthorizationEntry
	if err := xdr.SafeUnmarshalBase64(v.UnsignedEntryXDR, &entry); err != nil {
		t.Fatalf("decoding the vector entry: %v", err)
	}
	return testEnvelopeXDR(t, testPaymentOperation(t),
		testInvokeOperation(sourceAccountEntry(entry.RootInvocation), entry)), v
}

func TestTreeReportsEveryEntryOfAnEnvelope(t *testing.T) {
	envelope, _ := mixedEnvelope(t)

	t.Run("ascii", func(t *testing.T) {
		stdout, _, err := runCLI(t, "tree", "--entry", envelope)
		if err != nil {
			t.Fatalf("tree returned an error: %v", err)
		}
		for _, want := range []string{"operation 1 entry 0:\n", "operation 1 entry 1:\n", "source_account", "address_v2"} {
			if !strings.Contains(stdout, want) {
				t.Errorf("output does not contain %q:\n%s", want, stdout)
			}
		}
		if strings.Index(stdout, "operation 1 entry 0:") > strings.Index(stdout, "operation 1 entry 1:") {
			t.Errorf("entries are not in envelope order:\n%s", stdout)
		}
	})

	t.Run("dot", func(t *testing.T) {
		stdout, _, err := runCLI(t, "tree", "--entry", envelope, "--format", "dot")
		if err != nil {
			t.Fatalf("tree returned an error: %v", err)
		}
		if got := strings.Count(stdout, "digraph"); got != 2 {
			t.Errorf("got %d DOT graphs, want one per entry (2):\n%s", got, stdout)
		}
	})

	t.Run("json", func(t *testing.T) {
		stdout, _, err := runCLI(t, "tree", "--entry", envelope, "--json")
		if err != nil {
			t.Fatalf("tree returned an error: %v", err)
		}
		var reports []struct {
			OperationIndex int    `json:"operation_index"`
			EntryIndex     int    `json:"entry_index"`
			CredentialType string `json:"credential_type"`
		}
		if err := json.Unmarshal([]byte(stdout), &reports); err != nil {
			t.Fatalf("the output is not a JSON array: %v\n%s", err, stdout)
		}
		if len(reports) != 2 || reports[0].CredentialType != "source_account" || reports[1].CredentialType != "address_v2" ||
			reports[0].OperationIndex != 1 || reports[1].EntryIndex != 1 {
			t.Fatalf("unexpected reports: %+v", reports)
		}
	})

	t.Run("an envelope with no invoke operation", func(t *testing.T) {
		_, _, err := runCLI(t, "tree", "--entry", testEnvelopeXDR(t, testPaymentOperation(t)))
		if err == nil {
			t.Fatal("tree accepted an envelope with no authorization entries")
		}
	})
}

func TestPayloadTextReportsEveryEntryOfAnEnvelope(t *testing.T) {
	envelope, v := mixedEnvelope(t)

	stdout, _, err := runCLI(t, "payload", "--entry", envelope, "--valid-until", "1234567", "--network", "testnet")
	if err != nil {
		t.Fatalf("payload returned an error: %v", err)
	}
	for _, want := range []string{
		"operation 1 entry 0: source-account credentials, which carry no payload\n",
		"operation 1 entry 1 preimage: " + v.PreimageXDR + "\n",
		"operation 1 entry 1 payload:  " + v.PayloadHex + "\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output does not contain %q:\n%s", want, stdout)
		}
	}
}

func TestBundleCoversEveryEntryOfAnEnvelope(t *testing.T) {
	envelope, v := mixedEnvelope(t)
	path := filepath.Join(t.TempDir(), "bundle.json")
	if _, stderr, err := runCLI(t, "bundle", "create", "--entry", envelope,
		"--network", v.NetworkPassphrase, "--valid-until", "1234567", "--out", path); err != nil {
		t.Fatalf("create: %v: %s", err, stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var bundle offlineBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatal(err)
	}
	if len(bundle.Entries) != 2 {
		t.Fatalf("bundle holds %d entries, want 2", len(bundle.Entries))
	}
	if first := bundle.Entries[0]; !first.SourceAccount || first.Payload != "" || first.OperationIndex != 1 || first.EntryIndex != 0 {
		t.Errorf("first entry is not the source-account entry at operation 1 entry 0: %+v", first)
	}
	if second := bundle.Entries[1]; second.SourceAccount || second.Payload != v.PayloadHex || second.EntryIndex != 1 {
		t.Errorf("second entry does not carry the vector's payload at entry 1: %+v", second)
	}

	t.Run("verify text", func(t *testing.T) {
		stdout, _, err := runCLI(t, "bundle", "verify", "--bundle", path)
		if err != nil {
			t.Fatalf("verify: %v\n%s", err, stdout)
		}
		if !strings.Contains(stdout, "entry 1/1: address_v2 ") || !strings.HasSuffix(stdout, "verified\n") {
			t.Fatalf("unexpected verify output:\n%s", stdout)
		}
	})

	t.Run("verify json from stdin", func(t *testing.T) {
		stdout, _, err := runCLIStdin(t, nil, string(data), "bundle", "verify", "--bundle", "-", "--json",
			"--expect-digest", bundleDigest(data))
		if err != nil {
			t.Fatalf("verify: %v\n%s", err, stdout)
		}
		var report bundleReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("not a JSON report: %v\n%s", err, stdout)
		}
		if !report.Verified || report.Entries != 2 || report.Digest != bundleDigest(data) || len(report.Failures) != 0 {
			t.Fatalf("unexpected report: %+v", report)
		}
	})

	t.Run("an edited payload fails", func(t *testing.T) {
		edited := strings.Replace(string(data), v.PayloadHex, strings.Repeat("0", 64), 1)
		stdout, _, err := runCLIStdin(t, nil, edited, "bundle", "verify", "--bundle", "-", "--json")
		if ExitCode(err) != ExitVerificationFailed {
			t.Fatalf("exit %d (%v), want %d", ExitCode(err), err, ExitVerificationFailed)
		}
		var report bundleReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("not a JSON report: %v\n%s", err, stdout)
		}
		if report.Verified || len(report.Failures) != 1 || !strings.HasPrefix(report.Failures[0], "entries[1].payload:") {
			t.Fatalf("unexpected report: %+v", report)
		}
	})
}

func TestBundleRefusesBadInput(t *testing.T) {
	v := loadVector(t, "legacy_single_testnet")
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"extra argument": {[]string{"create", "--entry", v.UnsignedEntryXDR, "--network", "testnet", "--valid-until", "1", "extra"}, ExitUsageError},
		"no network":     {[]string{"create", "--entry", v.UnsignedEntryXDR, "--valid-until", "1"}, ExitUsageError},
		"expiry beyond a ledger number": {
			[]string{"create", "--entry", v.UnsignedEntryXDR, "--network", "testnet", "--valid-until", "4294967296"}, ExitUsageError,
		},
		"envelope with no entries": {
			[]string{"create", "--entry", testEnvelopeXDR(t, testInvokeOperation()), "--network", "testnet", "--valid-until", "1"},
			ExitVerificationFailed,
		},
		"verify needs a bundle": {[]string{"verify"}, ExitUsageError},
	} {
		_, _, err := runCLI(t, append([]string{"bundle"}, c.args...)...)
		if ExitCode(err) != c.code {
			t.Errorf("%s: exit %d (%v), want %d", name, ExitCode(err), err, c.code)
		}
	}

	t.Run("a file that is not a bundle", func(t *testing.T) {
		for name, content := range map[string]string{
			"not json":      "not json",
			"trailing data": `{"format":"x"} {}`,
		} {
			stdout, _, err := runCLIStdin(t, nil, content, "bundle", "verify", "--bundle", "-")
			if ExitCode(err) != ExitVerificationFailed || !strings.Contains(stdout, "FAIL file:") {
				t.Errorf("%s: exit %d (%v), output %q", name, ExitCode(err), err, stdout)
			}
		}
	})
}
