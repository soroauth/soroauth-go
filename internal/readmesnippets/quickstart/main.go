// Command quickstart is the README's Quickstart, verbatim.
//
// The region between the snippet markers is the whole program a reader saves as
// main.go. TestReadmeSnippetsMatchTheirSource keeps the README identical to it,
// and TestQuickstartProducesASignedEntry runs it.

// snippet:start quickstart
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
)

func main() {
	// A throwaway key. Yours comes from wherever you keep it.
	signer := soroauth.NewEd25519Signer(keypair.MustRandom())

	// The call being approved: hello() on a placeholder contract.
	contract := xdr.ContractId{1}
	invocation := xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{
					Type:       xdr.ScAddressTypeScAddressTypeContract,
					ContractId: &contract,
				},
				FunctionName: "hello",
			},
		},
	}

	entry, err := soroauth.AuthorizeInvocation(context.Background(),
		soroauth.AuthorizeInvocationParams{
			Signer:     signer,
			Invocation: invocation,
			// The last ledger the signature is valid for. On a real network,
			// count from the latest ledger with soroauth.ExpirationAfter.
			ValidUntilLedger:  1_000_000,
			NetworkPassphrase: network.TestNetworkPassphrase,
		})
	check(err)

	encoded, err := xdr.MarshalBase64(entry)
	check(err)
	fmt.Println(encoded) // the signed entry, as base64 XDR
}

// check stops the program on an error.
func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// snippet:end quickstart
