package azurekv_test

import (
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/soroauth/soroauth-go/adapters/azurekv"
)

func ExampleNewSigner() {
	// A typed-nil client, to show what the constructor does with one rather
	// than to reach Azure Key Vault: the example runs offline and makes no
	// network call. In real code this is a *azkeys.Client built with the
	// vault URL and a credential.
	var client *azkeys.Client
	signer, err := azurekv.NewSigner(
		"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
		"soroauth-key",
		"keyVersion",
		client,
	)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Printf("signer address: %s\n", signer.Address())

	// Output: error: azurekv: new signer: no signer for address
}
