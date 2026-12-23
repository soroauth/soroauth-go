package soroauth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/policy"
	"github.com/soroauth/soroauth-go/signertest"
)

func conformanceKey(t *testing.T, label string) *keypair.Full {
	t.Helper()
	kp, err := keypair.FromRawSeed(sha256.Sum256([]byte(label)))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// verifyAccountSignature checks a built-in classic account signature, so the
// conformance run also proves the shipped signers' output is valid and not
// merely well-behaved.
func verifyAccountSignature(signature xdr.ScVal, payload [32]byte) error {
	if signature.Type != xdr.ScValTypeScvVec || signature.Vec == nil || *signature.Vec == nil {
		return fmt.Errorf("signature is %s, not a vector", signature.Type)
	}
	for i, element := range **signature.Vec {
		if element.Type != xdr.ScValTypeScvMap || element.Map == nil || *element.Map == nil {
			return fmt.Errorf("element %d is not a map", i)
		}
		var pub, sig []byte
		for _, entry := range **element.Map {
			if entry.Key.Sym == nil || entry.Val.Bytes == nil {
				continue
			}
			switch string(*entry.Key.Sym) {
			case "public_key":
				pub = *entry.Val.Bytes
			case "signature":
				sig = *entry.Val.Bytes
			}
		}
		if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, payload[:], sig) {
			return fmt.Errorf("signature %d does not verify", i)
		}
	}
	return nil
}

type conformanceSignerCase struct {
	name           string
	implementation string
	signer         soroauth.Signer
	deterministic  bool
	verify         func(xdr.ScVal, [32]byte) error
}

func conformanceVaultSigner(t *testing.T, kp *keypair.Full) soroauth.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("soroauth-conformance-a"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	publicKey := privateKey.Public().(ed25519.PublicKey)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/conformance":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"type":           "ed25519",
					"latest_version": 1,
					"keys": map[string]string{
						"1": base64.StdEncoding.EncodeToString(publicKey),
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/conformance":
			var request struct {
				Input string `json:"input"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decoding the Vault conformance request: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			input, err := base64.StdEncoding.DecodeString(request.Input)
			if err != nil {
				t.Errorf("decoding the Vault conformance payload: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			sig := ed25519.Sign(privateKey, input)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{
					"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	signer, err := soroauth.NewVaultSigner(t.Context(), soroauth.VaultConfig{
		BaseURL: server.URL,
		Token:   "conformance-test-token",
		KeyName: "conformance",
		Address: kp.Address(),
	})
	if err != nil {
		t.Fatalf("creating the Vault conformance signer: %v", err)
	}
	return signer
}

type conformanceLedgerTransport struct {
	seed     [32]byte
	preimage []byte
}

func (l *conformanceLedgerTransport) Exchange(ctx context.Context, apdu []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(apdu) < 5 || len(apdu) < 5+int(apdu[4]) {
		return nil, fmt.Errorf("invalid APDU")
	}
	data := apdu[5 : 5+int(apdu[4])]
	switch apdu[1] {
	case 0x02:
		publicKey := ed25519.NewKeyFromSeed(l.seed[:]).Public().(ed25519.PublicKey)
		return append(append([]byte(nil), publicKey...), 0x90, 0x00), nil
	case 0x0a:
		if apdu[2] == 0x00 {
			if len(data) == 0 {
				return nil, fmt.Errorf("empty first signing APDU")
			}
			pathLength := int(data[0])
			offset := 1 + 4*pathLength
			if offset > len(data) {
				return nil, fmt.Errorf("invalid path framing")
			}
			l.preimage = append(l.preimage, data[offset:]...)
		} else {
			l.preimage = append(l.preimage, data...)
		}
		if apdu[3] == 0x80 {
			return []byte{0x90, 0x00}, nil
		}
		digest := sha256.Sum256(l.preimage)
		l.preimage = nil
		signature := ed25519.Sign(ed25519.NewKeyFromSeed(l.seed[:]), digest[:])
		return append(append([]byte(nil), signature...), 0x90, 0x00), nil
	default:
		return []byte{0x6d, 0x00}, nil
	}
}

func shippedSignerCases(t *testing.T) []conformanceSignerCase {
	t.Helper()
	a, b := conformanceKey(t, "soroauth-conformance-a"), conformanceKey(t, "soroauth-conformance-b")

	multi, err := soroauth.NewAccountMultiSigner(a.Address(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := soroauth.NewFallbackSigner([]soroauth.Signer{soroauth.NewEd25519Signer(a), soroauth.NewEd25519Signer(a)})
	if err != nil {
		t.Fatal(err)
	}
	quorum, err := soroauth.NewQuorumSigner(2, []soroauth.Signer{soroauth.NewEd25519Signer(a), soroauth.NewEd25519Signer(a)})
	if err != nil {
		t.Fatal(err)
	}
	ed := soroauth.NewEd25519Signer(a)
	viaFunc := soroauth.SignerFunc(a.Address(), ed.Sign)
	pinned, err := soroauth.PinSignerToNetwork(ed, network.TestNetworkPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	threshold, err := soroauth.NewThresholdSigner(a.Address(), 1, a.Address())
	if err != nil {
		t.Fatal(err)
	}
	round, err := threshold.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := threshold.Contribute(t.Context(), round, []byte("public conformance share")); err != nil {
		t.Fatal(err)
	}
	party, err := soroauth.NewThresholdPartySigner(a.Address(), ed)
	if err != nil {
		t.Fatal(err)
	}
	ledgerSeed := sha256.Sum256([]byte("soroauth-conformance-a"))
	ledger, err := soroauth.NewLedgerSigner(t.Context(), &conformanceLedgerTransport{seed: ledgerSeed})
	if err != nil {
		t.Fatal(err)
	}

	return []conformanceSignerCase{
		{name: "ed25519", implementation: "ed25519Signer", signer: ed, deterministic: true, verify: verifyAccountSignature},
		{name: "account multisig", implementation: "accountMultiSigner", signer: multi, deterministic: true, verify: verifyAccountSignature},
		{name: "signer func", implementation: "FuncSigner", signer: viaFunc, deterministic: true, verify: verifyAccountSignature},
		{name: "retry wrapper", implementation: "retriedSigner", signer: soroauth.WithRetry(ed, soroauth.RetryConfig{Attempts: 2}), deterministic: true, verify: verifyAccountSignature},
		{name: "fallback chain", implementation: "chainSigner", signer: fallback, deterministic: true, verify: verifyAccountSignature},
		{name: "quorum chain", implementation: "chainSigner", signer: quorum, deterministic: true, verify: verifyAccountSignature},
		{name: "rate limiter", implementation: "rateLimitedSigner", signer: soroauth.WithRateLimit(ed, soroauth.RateLimitConfig{Rate: 100, Interval: time.Hour, Mode: soroauth.RateLimitRefuse}), deterministic: true, verify: verifyAccountSignature},
		{name: "network pinning", implementation: "networkPinnedSigner", signer: pinned, deterministic: true, verify: verifyAccountSignature},
		{name: "address cache", implementation: "CachedSigner", signer: soroauth.NewCachedSigner(ed, 0), deterministic: true, verify: verifyAccountSignature},
		// The reference threshold implementation emits opaque accumulated
		// share bytes, not a classic signature bound to each tested payload.
		{name: "threshold", implementation: "thresholdSignerImpl", signer: threshold, deterministic: false},
		{name: "threshold party", implementation: "ThresholdPartySigner", signer: party, deterministic: true, verify: verifyAccountSignature},
		{name: "Vault", implementation: "VaultSigner", signer: conformanceVaultSigner(t, a), deterministic: true, verify: verifyAccountSignature},
		{name: "policy", implementation: "", signer: policy.NewPolicySigner(ed, nil), deterministic: true, verify: verifyAccountSignature},
		{name: "Ledger", implementation: "LedgerSigner", signer: ledger, deterministic: true, verify: verifyAccountSignature},
	}
}

// TestShippedSignersConform runs every Signer this package ships through the
// conformance suite.
func TestShippedSignersConform(t *testing.T) {
	for _, tt := range shippedSignerCases(t) {
		t.Run(tt.name, func(t *testing.T) {
			signertest.Check(t, tt.signer)

			// signertest.Check (since #941) covers only preimage isolation.
			// The verification and determinism this suite asked of each
			// signer under the old signertest.Run are asserted here instead,
			// so no shipped signer stops being checked for what it signs.
			if tt.verify == nil && !tt.deterministic {
				return
			}
			preimage, payload, err := signertest.DefaultFixture(tt.signer.Address())
			if err != nil {
				t.Fatalf("signertest.DefaultFixture: %v", err)
			}
			first, err := tt.signer.Sign(t.Context(), preimage, payload)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if tt.verify != nil {
				if err := tt.verify(first, payload); err != nil {
					t.Errorf("signature does not verify: %v", err)
				}
			}
			if tt.deterministic {
				second, err := tt.signer.Sign(t.Context(), preimage, payload)
				if err != nil {
					t.Fatalf("second Sign: %v", err)
				}
				a, errA := first.MarshalBinary()
				b, errB := second.MarshalBinary()
				if errA != nil || errB != nil {
					t.Fatalf("marshalling the signatures: %v, %v", errA, errB)
				}
				if string(a) != string(b) {
					t.Errorf("signing the same payload twice gave different signatures")
				}
			}
		})
	}
}

// TestRootSignerImplementationsAreRegistered keeps newly added Signer
// implementations from silently missing both conformance testing and a
// documented exclusion.
func TestRootSignerImplementationsAreRegistered(t *testing.T) {
	registered := map[string]bool{
		"passkeyAssertionSigner": true, // A single WebAuthn assertion is challenge-bound; tested by passkey_test.go.
		"precomputedSigner":      true, // Internal batch-presence adapter; its signature is precomputed by design.
		"PayloadReplayGuard":     true, // Duplicate refusal intentionally conflicts with signertest's repeat-sign check.
		"passkeyCallbackSigner":  true, // Produces whatever the caller's WebAuthn callback returns; tested by passkey_test.go.
	}
	for _, tc := range shippedSignerCases(t) {
		if tc.implementation != "" {
			registered[tc.implementation] = true
		}
	}

	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".go") || strings.HasSuffix(file.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file.Name(), nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", file.Name(), err)
		}
		for _, declaration := range parsed.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "Sign" || !isSignerMethod(fn) {
				continue
			}
			receiver := fn.Recv.List[0].Type
			if pointer, ok := receiver.(*ast.StarExpr); ok {
				receiver = pointer.X
			}
			if ident, ok := receiver.(*ast.Ident); ok {
				found[ident.Name] = true
			}
		}
	}
	for implementation := range found {
		if !registered[implementation] {
			t.Errorf("root Signer implementation %q is not in TestShippedSignersConform or its explicit exclusions", implementation)
		}
	}
	for implementation := range registered {
		if !found[implementation] {
			t.Errorf("registered root Signer implementation %q was not found", implementation)
		}
	}
}

func isSignerMethod(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Type.Params == nil || fn.Type.Results == nil {
		return false
	}
	params := fn.Type.Params.List
	results := fn.Type.Results.List
	return len(params) == 3 &&
		isQualifiedType(params[0].Type, "context", "Context") &&
		isQualifiedType(params[1].Type, "xdr", "HashIdPreimage") &&
		isByteArray32(params[2].Type) &&
		len(results) == 2 &&
		isQualifiedType(results[0].Type, "xdr", "ScVal") &&
		isIdentType(results[1].Type, "error")
}

func isQualifiedType(expr ast.Expr, pkg, name string) bool {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != name {
		return false
	}
	ident, ok := selector.X.(*ast.Ident)
	return ok && ident.Name == pkg
}

func isByteArray32(expr ast.Expr) bool {
	array, ok := expr.(*ast.ArrayType)
	if !ok {
		return false
	}
	length, ok := array.Len.(*ast.BasicLit)
	if !ok || length.Value != "32" {
		return false
	}
	return isIdentType(array.Elt, "byte")
}

func isIdentType(expr ast.Expr, name string) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == name
}
