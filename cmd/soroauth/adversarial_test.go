package main

import (
	"strings"
	"testing"
	"time"

	"github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// This file drives every CLI flag that accepts a base64 authorization entry
// (or envelope) with the fixture vocabulary adversarial_test.go uses at the
// library boundary: malformed base64, truncated XDR, an oversized blob, and
// an entry nested past soroauth.MaxDecodeDepth. The library's own decode path
// is fuzzed and bounded (decode.go, decode_test.go); what is not covered to
// the same standard is the CLI's handling of a bad value pasted into --entry
// and its siblings, including whether it ever prints a secret while refusing
// one. See issue #791.

// dummyContractAddress is a well-formed contract ScAddress: enough for the
// SDK's own marshaller, which panics on a zero-value address rather than
// erroring, so every hand-built fixture below needs a real one.
func dummyContractAddress(t *testing.T) xdr.ScAddress {
	t.Helper()
	var id xdr.ContractId
	addr, err := xdr.NewScAddress(xdr.ScAddressTypeScAddressTypeContract, id)
	if err != nil {
		t.Fatalf("building a dummy contract address: %v", err)
	}
	return addr
}

// adversarialEntries returns a few known-bad base64 entries plus the fixture
// name each should be reported under, so a timeout, panic or oversized read
// in one case does not hide the others.
func adversarialEntries(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"not base64":   "not-base64-at-all!!",
		"truncated":    truncatedEntry(t),
		"oversized":    oversizedEntry(t),
		"too deep":     superDeepEntryForCLI(t, int(soroauth.MaxDecodeDepth)*4),
		"empty string": "",
		"whitespace":   "   \t\n  ",
	}
}

// truncatedEntry is a real, validly-formed entry's base64 cut in half: still
// decodes as base64, but not as complete XDR.
func truncatedEntry(t *testing.T) string {
	t.Helper()
	entry := xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: xdr.SorobanAuthorizedInvocation{
			Function: xdr.SorobanAuthorizedFunction{
				Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
				ContractFn: &xdr.InvokeContractArgs{
					ContractAddress: dummyContractAddress(t),
					FunctionName:    xdr.ScSymbol("transfer"),
				},
			},
		},
	}
	full, err := xdr.MarshalBase64(entry)
	if err != nil {
		t.Fatalf("marshalling a minimal entry: %v", err)
	}
	return full[:len(full)/2]
}

// oversizedEntry is valid base64, decoding to well past
// soroauth.MaxDecodeInputBytes, built from repeated padding rather than a
// giant invocation tree, so this case isolates the size bound from the depth
// bound.
func oversizedEntry(t *testing.T) string {
	t.Helper()
	leaf := xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: dummyContractAddress(t),
				FunctionName:    xdr.ScSymbol(strings.Repeat("a", 32)),
				Args:            make([]xdr.ScVal, 0, 1),
			},
		},
	}
	args := make([]xdr.ScVal, 0, 200000)
	for i := 0; i < 200000; i++ {
		args = append(args, xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: new(xdr.Uint32)})
	}
	leaf.Function.ContractFn.Args = args
	entry := xdr.SorobanAuthorizationEntry{
		Credentials:    xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: leaf,
	}
	encoded, err := xdr.MarshalBase64(entry)
	if err != nil {
		t.Fatalf("marshalling an oversized entry: %v", err)
	}
	if len(encoded) <= int(soroauth.MaxDecodeInputBytes) {
		t.Fatalf("fixture is only %d bytes, want more than MaxDecodeInputBytes (%d)", len(encoded), soroauth.MaxDecodeInputBytes)
	}
	return encoded
}

// superDeepEntryForCLI mirrors the library's own superDeepEntry (decode_test.go):
// a source-account entry nested well past MaxDecodeDepth, built directly from
// xdr types so construction itself carries no depth check. It is duplicated
// here, not imported, because it belongs to the different package under
// test (main, not soroauth) and the fixture is small enough that vendoring it
// is clearer than exporting a test-only helper from the library.
func superDeepEntryForCLI(t *testing.T, depth int) string {
	t.Helper()
	leaf := xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: dummyContractAddress(t),
				FunctionName:    xdr.ScSymbol("transfer"),
			},
		},
	}
	for i := 0; i < depth; i++ {
		leaf = xdr.SorobanAuthorizedInvocation{
			Function:       leaf.Function,
			SubInvocations: []xdr.SorobanAuthorizedInvocation{leaf},
		}
	}
	entry := xdr.SorobanAuthorizationEntry{
		Credentials:    xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: leaf,
	}
	encoded, err := xdr.MarshalBase64(entry)
	if err != nil {
		t.Fatalf("marshalling a %d-level entry: %v", depth, err)
	}
	return encoded
}

// adversarialInvocations is one call per CLI entrypoint that accepts a
// base64 entry or envelope through a single flag, run against every
// adversarial fixture. Each entry names its flag so a new subcommand that
// grows a base64 flag has an obvious place to add a row.
type adversarialInvocation struct {
	name string
	args func(entry string) []string
}

func adversarialInvocations() []adversarialInvocation {
	return []adversarialInvocation{
		{"inspect", func(e string) []string { return []string{"inspect", "--entry", e} }},
		{"payload", func(e string) []string {
			return []string{"payload", "--entry", e, "--valid-until", "1234567", "--network", "testnet"}
		}},
		{"verify", func(e string) []string {
			return []string{"verify", "--entry", e, "--network", "testnet"}
		}},
		{"tree", func(e string) []string { return []string{"tree", "--entry", e} }},
		{"delegates", func(e string) []string {
			return []string{"delegates", "--entry", e, "--valid-until", "1234567", "--delegate",
				"GCCD6AJOYZCUAQLX32ZJF2MKFFAUJ53PVCFQI3RHWKL3V47QYE2BNAUT"}
		}},
		{"diff", func(e string) []string { return []string{"diff", "--before", e, "--after", e} }},
	}
}

// TestCLIRefusesAdversarialBase64 is the acceptance criterion: every
// base64-accepting flag refuses malformed, truncated, oversized and deeply
// nested input cleanly — a non-zero exit and a bounded, timely error — never
// a panic or a hang. go test's own default per-test deadline is what proves
// "no hang": a case that spins forever fails the build on timeout, with no
// extra bookkeeping required here.
func TestCLIRefusesAdversarialBase64(t *testing.T) {
	fixtures := adversarialEntries(t)
	for _, inv := range adversarialInvocations() {
		for fixtureName, entry := range fixtures {
			t.Run(inv.name+"/"+fixtureName, func(t *testing.T) {
				done := make(chan struct{})
				var stdout, stderr string
				var err error
				go func() {
					defer close(done)
					stdout, stderr, err = runCLI(t, inv.args(entry)...)
				}()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatalf("%s with %s input did not return within 10s", inv.name, fixtureName)
				}
				if err == nil {
					t.Fatalf("%s accepted %s input (stdout=%q)", inv.name, fixtureName, stdout)
				}
				// entry == "" would trivially "match" any string; there is
				// nothing to echo back in that case.
				if entry != "" && (strings.Contains(stdout, entry) || strings.Contains(stderr, entry)) {
					t.Errorf("%s echoed the %s input back verbatim", inv.name, fixtureName)
				}
			})
		}
	}
}

// TestCLIDeepNestingIsRefusedByTheDocumentedBound checks the second half of
// the "too deep" acceptance criterion: the bound that catches a pathological
// delegate or invocation tree must be the library's documented
// ErrDecodeLimit, not an incidental timeout, an OOM, or a generic parse
// failure that happens to also reject it.
func TestCLIDeepNestingIsRefusedByTheDocumentedBound(t *testing.T) {
	entry := superDeepEntryForCLI(t, int(soroauth.MaxDecodeDepth)*4)
	for _, inv := range adversarialInvocations() {
		t.Run(inv.name, func(t *testing.T) {
			_, stderr, err := runCLI(t, inv.args(entry)...)
			if err == nil {
				t.Fatalf("%s accepted a %d-level entry", inv.name, int(soroauth.MaxDecodeDepth)*4)
			}
			if !strings.Contains(stderr, "decode limit") && !strings.Contains(err.Error(), "decode limit") {
				t.Errorf("%s refused the deep entry without citing the decode limit: stderr=%q err=%v", inv.name, stderr, err)
			}
		})
	}
}

// TestCLIAdversarialInputNeverLeaksASecret covers the standing rule in
// sign_test.go's TestSignNeverPrintsTheSecret against this file's fixtures
// specifically: a malformed or oversized --entry must not cause --secret-env's
// value to appear in any output, including the sign command's own error path.
func TestCLIAdversarialInputNeverLeaksASecret(t *testing.T) {
	signer := vectorKeypair(t, "soroauth-vector-signer-1")
	seed := signer.Seed()
	for fixtureName, entry := range adversarialEntries(t) {
		t.Run(fixtureName, func(t *testing.T) {
			stdout, stderr, err := runCLIEnv(t, map[string]string{"SEED": seed},
				"sign", "--entry", entry, "--valid-until", "1234567", "--network", "testnet", "--secret-env", "SEED")
			message := ""
			if err != nil {
				message = err.Error()
			}
			for stream, text := range map[string]string{"stdout": stdout, "stderr": stderr, "error": message} {
				if strings.Contains(text, seed) {
					t.Errorf("%s leaked the secret on %s input: %q", stream, fixtureName, text)
				}
			}
		})
	}
}
