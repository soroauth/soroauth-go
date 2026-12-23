// Command remote-signer runs the reference remote signer and its client on
// loopback, with the controls a deployment needs around them. It is a starting
// point to read and adapt, not a production service; see README.md.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/remote"
)

const validUntil = 1234567

func main() {
	if err := run(context.Background(), os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "remote signer example:", err)
		os.Exit(1)
	}
}

// contractID is the one contract the demo policy signs for.
var contractID = xdr.ContractId(sha256.Sum256([]byte("remote-signer-example-contract")))

func invocation(function string) xdr.SorobanAuthorizedInvocation {
	id := contractID
	return xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id},
				FunctionName:    xdr.ScSymbol(function),
				Args:            []xdr.ScVal{},
			},
		},
	}
}

// newHandler assembles the server: guard, then the reference protocol server,
// then the policy in front of the key.
func newHandler(key *keypair.Full, token string, limit *limiter, log *logger) http.Handler {
	signer := policySigner{
		Signer:   soroauth.NewEd25519Signer(key),
		network:  xdr.Hash(network.ID(network.TestNetworkPassphrase)),
		contract: contractID,
		function: "approve",
		log:      log,
	}
	return guard(remote.NewServer(signer), token, limit, log)
}

// mismatchedRequest asks for a signature over a digest that is not the hash of
// the preimage it shows: the attack the protocol exists to stop.
func mismatchedRequest(address string) ([]byte, error) {
	preimage := xdr.HashIdPreimage{
		Type: xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization,
		SorobanAuthorization: &xdr.HashIdPreimageSorobanAuthorization{
			NetworkId:                 xdr.Hash(network.ID(network.TestNetworkPassphrase)),
			Nonce:                     1,
			SignatureExpirationLedger: validUntil,
			Invocation:                invocation("approve"),
		},
	}
	encoded, err := xdr.MarshalBase64(preimage)
	if err != nil {
		return nil, fmt.Errorf("encode preimage: %w", err)
	}
	other := sha256.Sum256([]byte("something else entirely"))
	return json.Marshal(remote.Request{
		Version:  remote.Version,
		Address:  address,
		Preimage: encoded,
		Payload:  hex.EncodeToString(other[:]),
	})
}

func run(ctx context.Context, out, logs io.Writer) error {
	log := &logger{out: logs}

	key, err := keypair.Random()
	if err != nil {
		return fmt.Errorf("generate demo signing key: %w", err)
	}
	// A real deployment provisions the token from a secret store.
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("generate demo token: %w", err)
	}
	token := hex.EncodeToString(secret)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen on loopback: %w", err)
	}
	server := &http.Server{
		Handler:           newHandler(key, token, newLimiter(200*time.Millisecond, 10), log),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	url := "http://" + listener.Addr().String()

	authorized := &http.Client{
		Timeout:   10 * time.Second,
		Transport: bearer{token: token, next: http.DefaultTransport},
	}
	sign := func(function string, client *http.Client) (xdr.SorobanAuthorizationEntry, error) {
		return soroauth.AuthorizeInvocation(ctx, soroauth.AuthorizeInvocationParams{
			Signer:            remote.NewSigner(url, key.Address(), remote.WithHTTPClient(client)),
			Invocation:        invocation(function),
			ValidUntilLedger:  validUntil,
			NetworkPassphrase: network.TestNetworkPassphrase,
		})
	}

	// 1. An authenticated request the policy allows.
	entry, err := sign("approve", authorized)
	if err != nil {
		return fmt.Errorf("authorize through remote signer: %w", err)
	}
	report, err := soroauth.VerifyEntry(entry, network.TestNetworkPassphrase)
	if err != nil {
		return fmt.Errorf("verify remotely signed entry: %w", err)
	}
	if !report.Verified() {
		return fmt.Errorf("remote signature did not verify: %+v", report.Nodes)
	}
	fmt.Fprintln(out, "allowed: signature verified")

	// 2. The same request without a token.
	if _, err := sign("approve", &http.Client{Timeout: 10 * time.Second}); err == nil {
		return fmt.Errorf("an unauthenticated request was signed")
	}
	fmt.Fprintln(out, "refused: no token")

	// 3. An authenticated request outside the policy.
	if _, err := sign("transfer", authorized); err == nil {
		return fmt.Errorf("a request outside the policy was signed")
	} else {
		fmt.Fprintln(out, "refused: outside the policy:", err)
	}

	// 4. A digest that does not match the preimage.
	body, err := mismatchedRequest(key.Address())
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url+remote.Path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build mismatched request: %w", err)
	}
	response, err := authorized.Do(request)
	if err != nil {
		return fmt.Errorf("send mismatched request: %w", err)
	}
	defer response.Body.Close()
	var answer remote.Response
	if err := json.NewDecoder(response.Body).Decode(&answer); err != nil {
		return fmt.Errorf("decode refusal: %w", err)
	}
	if response.StatusCode == http.StatusOK || answer.Signature != "" {
		return fmt.Errorf("a mismatched digest was signed")
	}
	fmt.Fprintln(out, "refused: digest mismatch:", answer.Error)
	return nil
}
