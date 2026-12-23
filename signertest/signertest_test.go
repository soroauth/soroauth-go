package signertest_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/remote"
	"github.com/soroauth/soroauth-go/signertest"
)

func deterministicKeypair(t *testing.T, label string) *keypair.Full {
	t.Helper()
	kp, err := keypair.FromRawSeed(sha256.Sum256([]byte(label)))
	if err != nil {
		t.Fatalf("deriving keypair %q: %v", label, err)
	}
	return kp
}

// staticSigner is a baseline signer that does not use the preimage at all.
func staticSigner(address string) soroauth.Signer {
	return soroauth.SignerFunc(address, func(context.Context, xdr.HashIdPreimage, [32]byte) (xdr.ScVal, error) {
		return xdr.ScVal{Type: xdr.ScValTypeScvVoid}, nil
	})
}

type fakeVault struct {
	rawPublicKey []byte
	kp           *keypair.Full
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/test-key":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"type":           "ed25519",
				"latest_version": 1,
				"keys":           map[string]any{"1": base64.StdEncoding.EncodeToString(f.rawPublicKey)},
			},
		})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/test-key":
		var req struct {
			Input string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		payload, err := base64.StdEncoding.DecodeString(req.Input)
		if err != nil || len(payload) != 32 {
			http.Error(w, "bad input", http.StatusBadRequest)
			return
		}
		sig, err := f.kp.Sign(payload)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)},
		})
	default:
		http.NotFound(w, r)
	}
}

type fakeLedger struct {
	seed        []byte
	accumulated []byte
}

func (f *fakeLedger) Exchange(ctx context.Context, apdu []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(apdu) < 5 {
		return nil, errors.New("short apdu")
	}
	ok := []byte{0x90, 0x00}
	data := apdu[5 : 5+int(apdu[4])]
	switch apdu[1] {
	case 0x02: // INS_GET_PK
		pub := ed25519.NewKeyFromSeed(f.seed).Public().(ed25519.PublicKey)
		return append(append([]byte{}, pub...), ok...), nil
	case 0x0A: // INS_SIGN_SOROBAN_AUTH
		if apdu[2] == 0x00 {
			segments := int(data[0])
			f.accumulated = append(f.accumulated, data[1+4*segments:]...)
		} else {
			f.accumulated = append(f.accumulated, data...)
		}
		if apdu[3] == 0x80 {
			return ok, nil
		}
		digest := sha256.Sum256(f.accumulated)
		f.accumulated = nil
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(f.seed), digest[:])
		return append(append([]byte{}, sig...), ok...), nil
	default:
		return []byte{0x6D, 0x00}, nil
	}
}

func testPasskeyKey(t *testing.T, label string) *ecdsa.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte(label))
	d := new(big.Int).SetBytes(seed[:])
	d.Mod(d, elliptic.P256().Params().N)
	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: d}
}

func testPasskeyAssertion(t *testing.T, key *ecdsa.PrivateKey, payload [32]byte) *soroauth.WebAuthnAssertion {
	t.Helper()
	authData := make([]byte, 37)
	authData[32] = 0x05 // UP | UV
	challenge := base64.RawURLEncoding.EncodeToString(payload[:])
	clientData := []byte(`{"type":"webauthn.get","challenge":"` + challenge + `","origin":"https://wallet.example"}`)
	assertion := &soroauth.WebAuthnAssertion{
		AuthenticatorData: authData,
		ClientDataJSON:    clientData,
		ChallengeString:   challenge,
	}
	digest := sha256.Sum256(assertion.SignedBytes())
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("signing test assertion: %v", err)
	}
	assertion.Signature = der
	return assertion
}

func TestEveryShippedSignerPassesThePreimageChecks(t *testing.T) {
	ctx := context.Background()

	t.Run("ed25519", func(t *testing.T) {
		kp := deterministicKeypair(t, "signertest-ed25519")
		signertest.Check(t, soroauth.NewEd25519Signer(kp))
	})

	t.Run("account multisig", func(t *testing.T) {
		account := deterministicKeypair(t, "signertest-multisig-account")
		k1 := deterministicKeypair(t, "signertest-multisig-1")
		k2 := deterministicKeypair(t, "signertest-multisig-2")
		signer, err := soroauth.NewAccountMultiSigner(account.Address(), k1, k2)
		if err != nil {
			t.Fatal(err)
		}
		signertest.Check(t, signer)
	})

	t.Run("passkey callback", func(t *testing.T) {
		address := deterministicKeypair(t, "signertest-passkey-callback").Address()
		signer := soroauth.NewPasskeySigner(address, make([]byte, 37),
			func(context.Context, xdr.HashIdPreimage, [32]byte) (xdr.ScVal, error) {
				return xdr.ScVal{Type: xdr.ScValTypeScvVoid}, nil
			})
		signertest.Check(t, signer)
	})

	t.Run("passkey assertion", func(t *testing.T) {
		key := testPasskeyKey(t, "signertest-passkey-assertion")
		address := deterministicKeypair(t, "signertest-passkey-wallet").Address()
		preimage, payload, err := signertest.DefaultFixture(address)
		if err != nil {
			t.Fatal(err)
		}
		assertion := testPasskeyAssertion(t, key, payload)
		signer := soroauth.NewPasskeySignerFromAssertion(address, &key.PublicKey, assertion,
			soroauth.RequireUserPresence(true), soroauth.RequireUserVerification(true))
		signertest.CheckWithPreimage(t, signer, preimage, payload)
	})

	t.Run("signer func", func(t *testing.T) {
		address := deterministicKeypair(t, "signertest-func").Address()
		signertest.Check(t, staticSigner(address))
	})

	t.Run("retry wrapper", func(t *testing.T) {
		address := deterministicKeypair(t, "signertest-retry").Address()
		signertest.Check(t, soroauth.WithRetry(staticSigner(address), soroauth.RetryConfig{Attempts: 1}))
	})

	t.Run("threshold", func(t *testing.T) {
		account := deterministicKeypair(t, "signertest-threshold-account")
		p1 := deterministicKeypair(t, "signertest-threshold-1")
		p2 := deterministicKeypair(t, "signertest-threshold-2")
		signer, err := soroauth.NewThresholdSigner(account.Address(), 2, p1.Address(), p2.Address())
		if err != nil {
			t.Fatal(err)
		}
		round, err := signer.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signer.ContributeFrom(ctx, round, p1.Address(), []byte("share-one")); err != nil {
			t.Fatal(err)
		}
		if _, err := signer.ContributeFrom(ctx, round, p2.Address(), []byte("share-two")); err != nil {
			t.Fatal(err)
		}
		signertest.Check(t, signer)
	})

	t.Run("threshold party", func(t *testing.T) {
		kp := deterministicKeypair(t, "signertest-threshold-party")
		party, err := soroauth.NewThresholdPartySigner(kp.Address(), soroauth.NewEd25519Signer(kp))
		if err != nil {
			t.Fatal(err)
		}
		signertest.Check(t, party)
	})

	t.Run("vault", func(t *testing.T) {
		kp := deterministicKeypair(t, "signertest-vault")
		raw, err := strkey.Decode(strkey.VersionByteAccountID, kp.Address())
		if err != nil {
			t.Fatal(err)
		}
		vault := httptest.NewServer(&fakeVault{rawPublicKey: raw, kp: kp})
		defer vault.Close()
		signer, err := soroauth.NewVaultSigner(ctx, soroauth.VaultConfig{
			BaseURL: vault.URL,
			Token:   "test-token",
			KeyName: "test-key",
			Address: kp.Address(),
		})
		if err != nil {
			t.Fatal(err)
		}
		signertest.Check(t, signer)
	})

	t.Run("ledger", func(t *testing.T) {
		seed := sha256.Sum256([]byte("signertest-ledger"))
		signer, err := soroauth.NewLedgerSigner(ctx, &fakeLedger{seed: seed[:]})
		if err != nil {
			t.Fatal(err)
		}
		signertest.Check(t, signer)
	})

	t.Run("remote", func(t *testing.T) {
		kp := deterministicKeypair(t, "signertest-remote")
		server := httptest.NewServer(remote.NewServer(soroauth.NewEd25519Signer(kp)))
		defer server.Close()
		signertest.Check(t, remote.NewSigner(server.URL, kp.Address()))
	})
}

type mutatingSigner struct {
	address string
	mutate  func(*xdr.HashIdPreimage)
}

func (s *mutatingSigner) Address() string { return s.address }

func (s *mutatingSigner) Sign(_ context.Context, preimage xdr.HashIdPreimage, _ [32]byte) (xdr.ScVal, error) {
	s.mutate(&preimage)
	return scVoid(), nil
}

func scVoid() xdr.ScVal { return xdr.ScVal{Type: xdr.ScValTypeScvVoid} }

func TestCheckFailsASignerThatMutatesThePreimage(t *testing.T) {
	address := deterministicKeypair(t, "signertest-mutate").Address()
	preimage, payload, err := signertest.DefaultFixture(address)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*xdr.HashIdPreimage)
	}{
		{
			name: "nonce",
			mutate: func(p *xdr.HashIdPreimage) {
				p.SorobanAuthorizationWithAddress.Nonce++
			},
		},
		{
			name: "function name",
			mutate: func(p *xdr.HashIdPreimage) {
				p.SorobanAuthorizationWithAddress.Invocation.Function.ContractFn.FunctionName = "tampered"
			},
		},
		{
			name: "sub-invocation argument",
			mutate: func(p *xdr.HashIdPreimage) {
				*p.SorobanAuthorizationWithAddress.Invocation.SubInvocations[0].Function.ContractFn.Args[0].U32 = 99
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer := &mutatingSigner{address: address, mutate: tt.mutate}
			err := signertest.VerifyWithPreimage(signer, preimage, payload)
			if err == nil {
				t.Fatal("VerifyWithPreimage accepted a signer that mutated the preimage")
			}
			if !strings.Contains(err.Error(), "mutated") {
				t.Errorf("error = %v, want a mutation failure", err)
			}
		})
	}

	t.Run("legacy arm", func(t *testing.T) {
		v2 := preimage.SorobanAuthorizationWithAddress
		legacy := xdr.HashIdPreimage{
			Type: xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization,
			SorobanAuthorization: &xdr.HashIdPreimageSorobanAuthorization{
				NetworkId:                 v2.NetworkId,
				Nonce:                     v2.Nonce,
				SignatureExpirationLedger: v2.SignatureExpirationLedger,
				Invocation:                v2.Invocation,
			},
		}
		legacyPayload, err := soroauth.Payload(legacy)
		if err != nil {
			t.Fatal(err)
		}
		signer := &mutatingSigner{address: address, mutate: func(p *xdr.HashIdPreimage) {
			p.SorobanAuthorization.Nonce++
		}}
		if err := signertest.VerifyWithPreimage(signer, legacy, legacyPayload); err == nil {
			t.Fatal("VerifyWithPreimage accepted a signer that mutated the legacy preimage")
		}
	})
}

type retainingSigner struct {
	address   string
	retained  xdr.HashIdPreimage
	retainedI *xdr.SorobanAuthorizedInvocation
}

func (s *retainingSigner) Address() string { return s.address }

func (s *retainingSigner) Sign(_ context.Context, preimage xdr.HashIdPreimage, _ [32]byte) (xdr.ScVal, error) {
	s.retained = preimage
	if preimage.SorobanAuthorizationWithAddress != nil {
		inv := preimage.SorobanAuthorizationWithAddress.Invocation
		s.retainedI = &inv
	}
	return scVoid(), nil
}

type retainingSliceSigner struct {
	address string
	args    []xdr.ScVal
}

func (s *retainingSliceSigner) Address() string { return s.address }

func (s *retainingSliceSigner) Sign(_ context.Context, preimage xdr.HashIdPreimage, _ [32]byte) (xdr.ScVal, error) {
	s.args = preimage.SorobanAuthorizationWithAddress.Invocation.Function.ContractFn.Args
	return scVoid(), nil
}

func TestCheckFailsASignerThatRetainsThePreimage(t *testing.T) {
	address := deterministicKeypair(t, "signertest-retain").Address()
	preimage, payload, err := signertest.DefaultFixture(address)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("whole preimage", func(t *testing.T) {
		signer := &retainingSigner{address: address}
		err := signertest.VerifyWithPreimage(signer, preimage, payload)
		if err == nil {
			t.Fatal("VerifyWithPreimage accepted a signer that retained the preimage")
		}
		if !strings.Contains(err.Error(), "retained") {
			t.Errorf("error = %v, want a retention failure", err)
		}
	})

	t.Run("nested invocation", func(t *testing.T) {
		// Store only the invocation value, not the top-level pointer. Its
		// nested pointers still keep the preimage's objects alive.
		holder := &invocationRetainer{address: address}
		err := signertest.VerifyWithPreimage(holder, preimage, payload)
		if err == nil {
			t.Fatal("VerifyWithPreimage accepted a signer that retained a nested invocation")
		}
	})

	t.Run("argument slice", func(t *testing.T) {
		signer := &retainingSliceSigner{address: address}
		err := signertest.VerifyWithPreimage(signer, preimage, payload)
		if err == nil {
			t.Fatal("VerifyWithPreimage accepted a signer that retained an argument slice")
		}
	})
}

type invocationRetainer struct {
	address string
	inv     *xdr.SorobanAuthorizedInvocation
}

func (s *invocationRetainer) Address() string { return s.address }

func (s *invocationRetainer) Sign(_ context.Context, preimage xdr.HashIdPreimage, _ [32]byte) (xdr.ScVal, error) {
	if preimage.SorobanAuthorizationWithAddress != nil {
		inv := preimage.SorobanAuthorizationWithAddress.Invocation
		s.inv = &inv
	}
	return scVoid(), nil
}

func TestCheckPassesACorrectSigner(t *testing.T) {
	address := deterministicKeypair(t, "signertest-correct").Address()
	if err := signertest.Verify(staticSigner(address)); err != nil {
		t.Fatalf("Verify rejected a correct signer: %v", err)
	}
}
