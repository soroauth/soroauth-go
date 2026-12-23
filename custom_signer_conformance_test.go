package soroauth_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/internal/readmesnippets"
	"github.com/soroauth/soroauth-go/signertest"
)

// TestDocumentedExampleSignerConformance runs the signer that
// docs/adding-a-signer.md points at through the shared Signer conformance
// suite. The example lives in internal/readmesnippets with the other
// documented code; its test lives here, in the package that owns those
// snippets, so a documented implementation cannot drift out of the Signer
// contract unnoticed.
//
// signertest.Check covers only that a signer neither mutates nor retains the
// preimage, so the rest of the contract is asserted here. A documented example
// that signs the wrong bytes would teach every new adapter to do the same.
func TestDocumentedExampleSignerConformance(t *testing.T) {
	kp, err := keypair.FromRawSeed(sha256.Sum256([]byte("soroauth-doc-example-signer")))
	if err != nil {
		t.Fatalf("deriving the example keypair: %v", err)
	}
	signer := readmesnippets.NewExampleSigner(kp)

	signertest.Check(t, signer)

	// Address is the node the signature is written onto, so it must be the
	// keypair's own address and must not change between calls.
	want := kp.Address()
	if got := signer.Address(); got != want {
		t.Fatalf("Address() = %q, want %q", got, want)
	}
	if got := signer.Address(); got != want {
		t.Fatalf("Address() changed between calls: %q then %q", want, got)
	}

	// A cancelled call must not reach the key, and must not return a value.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if sig, err := signer.Sign(cancelled, xdr.HashIdPreimage{}, [32]byte{}); err == nil {
		t.Fatalf("Sign returned %v for a cancelled context, want an error", sig.Type)
	} else if !errors.Is(err, context.Canceled) {
		t.Fatalf("Sign error = %v, want it to wrap context.Canceled", err)
	}

	// The whole path: the example signs an entry, and the library's own
	// verifier agrees the signature covers the payload the entry commits to.
	entry, err := soroauth.AuthorizeInvocation(context.Background(), soroauth.AuthorizeInvocationParams{
		Signer:            signer,
		Invocation:        testInvocation(t),
		ValidUntilLedger:  1234567,
		NetworkPassphrase: network.TestNetworkPassphrase,
	})
	if err != nil {
		t.Fatalf("AuthorizeInvocation: %v", err)
	}
	report, err := soroauth.VerifyEntry(entry, network.TestNetworkPassphrase)
	if err != nil {
		t.Fatalf("VerifyEntry: %v", err)
	}
	if !report.Verified() {
		t.Fatalf("the entry signed by the example does not verify:\n%s", report)
	}
	if report.Address != want {
		t.Fatalf("the signature landed on %q, want %q", report.Address, want)
	}
}

// testInvocation is a minimal contract call with one sub-invocation, built by
// hand so the test does not depend on a simulation result.
func testInvocation(t *testing.T) xdr.SorobanAuthorizedInvocation {
	t.Helper()
	contractID := xdr.ContractId(sha256.Sum256([]byte("soroauth-doc-example-contract")))
	subID := xdr.ContractId(sha256.Sum256([]byte("soroauth-doc-example-subcontract")))
	return xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{
					Type:       xdr.ScAddressTypeScAddressTypeContract,
					ContractId: &contractID,
				},
				FunctionName: xdr.ScSymbol("transfer"),
			},
		},
		SubInvocations: []xdr.SorobanAuthorizedInvocation{{
			Function: xdr.SorobanAuthorizedFunction{
				Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
				ContractFn: &xdr.InvokeContractArgs{
					ContractAddress: xdr.ScAddress{
						Type:       xdr.ScAddressTypeScAddressTypeContract,
						ContractId: &subID,
					},
					FunctionName: xdr.ScSymbol("check"),
				},
			},
		}},
	}
}
