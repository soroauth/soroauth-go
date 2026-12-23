package soroauth

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

type mockSigner struct {
	address string
	called  bool
}

func (m *mockSigner) Address() string {
	return m.address
}

func (m *mockSigner) Sign(ctx context.Context, preimage xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
	m.called = true
	return scVec(scBytes([]byte("sig"))), nil
}

func TestPinSignerToNetworkMainnetAndTestnet(t *testing.T) {
	kp := testKeypair(t, "network-pinning")
	inner := &mockSigner{address: kp.Address()}

	mainnetSigner, err := PinSignerToNetwork(inner, network.PublicNetworkPassphrase)
	if err != nil {
		Fatalf(t, "pinning mainnet signer: %v", err)
	}

	testnetSigner, err := PinSignerToNetwork(inner, network.TestNetworkPassphrase)
	if err != nil {
		Fatalf(t, "pinning testnet signer: %v", err)
	}

	// Build a mainnet preimage
	mainnetPreimage := xdr.HashIdPreimage{
		Type: xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization,
		SorobanAuthorization: &xdr.HashIdPreimageSorobanAuthorization{
			NetworkId: network.ID(network.PublicNetworkPassphrase),
		},
	}

	// Build a testnet preimage
	testnetPreimage := xdr.HashIdPreimage{
		Type: xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization,
		SorobanAuthorization: &xdr.HashIdPreimageSorobanAuthorization{
			NetworkId: network.ID(network.TestNetworkPassphrase),
		},
	}

	payload := [32]byte{1, 2, 3}

	// 1. Mainnet signer signs mainnet preimage: success
	inner.called = false
	if _, err := mainnetSigner.Sign(context.Background(), mainnetPreimage, payload); err != nil {
		Errorf(t, "mainnet signer on mainnet preimage error = %v, want nil", err)
	}
	if !inner.called {
		Errorf(t, "mainnet signer did not delegate to inner signer")
	}

	// 2. Mainnet signer refuses testnet preimage: ErrWrongNetwork
	inner.called = false
	if _, err := mainnetSigner.Sign(context.Background(), testnetPreimage, payload); !sentinelIs(err, ErrWrongNetwork) {
		Errorf(t, "mainnet signer on testnet preimage error = %v, want ErrWrongNetwork", err)
	}
	if inner.called {
		Errorf(t, "mainnet signer delegated despite network mismatch")
	}

	// 3. Testnet signer signs testnet preimage: success
	inner.called = false
	if _, err := testnetSigner.Sign(context.Background(), testnetPreimage, payload); err != nil {
		Errorf(t, "testnet signer on testnet preimage error = %v, want nil", err)
	}
	if !inner.called {
		Errorf(t, "testnet signer did not delegate to inner signer")
	}

	// 4. Testnet signer refuses mainnet preimage: ErrWrongNetwork
	inner.called = false
	if _, err := testnetSigner.Sign(context.Background(), mainnetPreimage, payload); !sentinelIs(err, ErrWrongNetwork) {
		Errorf(t, "testnet signer on mainnet preimage error = %v, want ErrWrongNetwork", err)
	}
	if inner.called {
		Errorf(t, "testnet signer delegated despite network mismatch")
	}

	// 5. Source-account arm or zero preimage (no preimage) is refused explicitly
	emptyPreimage := xdr.HashIdPreimage{}
	if _, err := mainnetSigner.Sign(context.Background(), emptyPreimage, payload); !sentinelIs(err, ErrWrongNetwork) {
		Errorf(t, "mainnet signer on empty preimage error = %v, want ErrWrongNetwork", err)
	}
}

// TestWithNetworkCheckRefusesMismatch confirms that AuthorizeEntry rejects a
// call when WithNetworkCheck detects that networkPassphrase and expected do not
// agree, and that the two golden-vector passphrases produce distinct payloads.
func TestWithNetworkCheckRefusesMismatch(t *testing.T) {
	kp := testKeypair(t, "soroauth-network-check")
	signer := NewEd25519Signer(kp)

	entry := entryForArm(t, xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2, 99)
	entry.Credentials.AddressV2.Address = mustParse(t, kp.Address())
	entry.Credentials.AddressV2.Signature = scVec()

	const testnet = network.TestNetworkPassphrase
	const mainnet = network.PublicNetworkPassphrase

	// Same passphrase: no error.
	if _, err := AuthorizeEntry(context.Background(), entry, signer, testValidUntilLedger,
		testnet, WithNetworkCheck(testnet)); err != nil {
		t.Errorf("same passphrase: got error %v, want nil", err)
	}

	// Mismatch: ErrWrongNetwork.
	if _, err := AuthorizeEntry(context.Background(), entry, signer, testValidUntilLedger,
		mainnet, WithNetworkCheck(testnet)); !errors.Is(err, ErrWrongNetwork) {
		t.Errorf("passphrase mismatch: got %v, want ErrWrongNetwork", err)
	}

	// Without the option, the default path is unchanged: signing on mainnet succeeds.
	if _, err := AuthorizeEntry(context.Background(), entry, signer, testValidUntilLedger,
		mainnet); err != nil {
		t.Errorf("no option: got error %v, want nil", err)
	}

	// Two passphrases must produce different payloads (the network ID binds the passphrase).
	testnetSigned, err := AuthorizeEntry(context.Background(), entry, signer, testValidUntilLedger, testnet)
	if err != nil {
		t.Fatalf("sign on testnet: %v", err)
	}
	mainnetSigned, err := AuthorizeEntry(context.Background(), entry, signer, testValidUntilLedger, mainnet)
	if err != nil {
		t.Fatalf("sign on mainnet: %v", err)
	}
	testnetSig, _ := testnetSigned.Credentials.AddressV2.Signature.MarshalBinary()
	mainnetSig, _ := mainnetSigned.Credentials.AddressV2.Signature.MarshalBinary()
	if bytes.Equal(testnetSig, mainnetSig) {
		t.Error("testnet and mainnet signatures are identical; network passphrase must bind the payload")
	}
}

func Fatalf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Fatalf(format, args...)
}

func Errorf(t testing.TB, format string, args ...any) {
	t.Helper()
	t.Errorf(format, args...)
}
