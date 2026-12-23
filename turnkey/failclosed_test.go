package turnkey

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/signertest"
)

// fakeTurnkey is a Turnkey API whose key lookup and activity responses are set
// per test, so each refusal path can be reached on its own.
type fakeTurnkey struct {
	keyStatus  int
	keyBody    any
	signStatus int
	// signBody builds the /submit response from the payload Turnkey was asked
	// to sign.
	signBody func(payload []byte) any
}

func (f *fakeTurnkey) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/keys/test-key-id":
		if f.keyStatus != 0 {
			w.WriteHeader(f.keyStatus)
		}
		_ = json.NewEncoder(w).Encode(f.keyBody)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/submit":
		var req struct {
			Parameters struct {
				SignRaw struct {
					Payload string `json:"payload"`
				} `json:"signRaw"`
			} `json:"parameters"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		payload, _ := base64.StdEncoding.DecodeString(req.Parameters.SignRaw.Payload)
		if f.signStatus != 0 {
			w.WriteHeader(f.signStatus)
		}
		_ = json.NewEncoder(w).Encode(f.signBody(payload))
	default:
		http.NotFound(w, r)
	}
}

// turnkeyFixtureKey is the key the fake API reports and, unless a test says
// otherwise, signs with.
const turnkeyFixtureLabel = "turnkey-failclosed-key"

func turnkeyFixtureAddress(t *testing.T) string {
	t.Helper()
	_, public := testEd25519Keypair(turnkeyFixtureLabel)
	address, err := strkey.Encode(strkey.VersionByteAccountID, public)
	if err != nil {
		t.Fatalf("encoding fixture address: %v", err)
	}
	return address
}

func turnkeyKeyBody(curve, publicKey string) any {
	return map[string]any{"key": map[string]any{"type": curve, "curve": curve, "publicKey": publicKey}}
}

func turnkeyActivity(status string, signature string, apiErr map[string]any) any {
	activity := map[string]any{
		"id":     "activity",
		"status": status,
		"result": map[string]any{"signRaw": map[string]any{"signature": signature}},
	}
	if apiErr != nil {
		activity["error"] = apiErr
	}
	return map[string]any{"activity": activity}
}

func goodTurnkey() *fakeTurnkey {
	_, public := testEd25519Keypair(turnkeyFixtureLabel)
	private, _ := testEd25519Keypair(turnkeyFixtureLabel)
	return &fakeTurnkey{
		keyBody: turnkeyKeyBody("ED25519", base64.StdEncoding.EncodeToString(public)),
		signBody: func(payload []byte) any {
			var p [32]byte
			copy(p[:], payload)
			return turnkeyActivity("ACTIVITY_STATUS_COMPLETED", signPayload(private, p), nil)
		},
	}
}

func turnkeyConfig(t *testing.T, server *httptest.Server) TurnkeyConfig {
	t.Helper()
	return TurnkeyConfig{
		BaseURL:        server.URL,
		OrganizationID: "test-org",
		PrivateKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PublicKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		KeyID:          "test-key-id",
		Address:        turnkeyFixtureAddress(t),
		HTTPClient:     server.Client(),
	}
}

func TestNewTurnkeySignerFailsClosed(t *testing.T) {
	_, public := testEd25519Keypair(turnkeyFixtureLabel)
	_, otherPublic := testEd25519Keypair("turnkey-failclosed-other-key")

	tests := []struct {
		name    string
		api     func() *fakeTurnkey
		config  func(TurnkeyConfig) TurnkeyConfig
		want    string
		wantErr error
	}{
		{
			name:   "relative base URL",
			config: func(c TurnkeyConfig) TurnkeyConfig { c.BaseURL = "/api"; return c },
			want:   "must be absolute",
		},
		{
			name:   "unparseable base URL",
			config: func(c TurnkeyConfig) TurnkeyConfig { c.BaseURL = "http://[::1"; return c },
			want:   "parsing base URL",
		},
		{
			name:   "private key is not base64",
			config: func(c TurnkeyConfig) TurnkeyConfig { c.PrivateKey = "%%%"; return c },
			want:   "decode private key",
		},
		{
			name:   "public key is not base64",
			config: func(c TurnkeyConfig) TurnkeyConfig { c.PublicKey = "%%%"; return c },
			want:   "decode public key",
		},
		{
			name: "key is not ed25519",
			api: func() *fakeTurnkey {
				f := goodTurnkey()
				f.keyBody = turnkeyKeyBody("SECP256K1", base64.StdEncoding.EncodeToString(public))
				return f
			},
			want: "need ED25519",
		},
		{
			name: "reported public key is not base64",
			api: func() *fakeTurnkey {
				f := goodTurnkey()
				f.keyBody = turnkeyKeyBody("ED25519", "%%%")
				return f
			},
			want: "decode public key",
		},
		{
			name: "reported public key is the wrong length",
			api: func() *fakeTurnkey {
				f := goodTurnkey()
				f.keyBody = turnkeyKeyBody("ED25519", base64.StdEncoding.EncodeToString(public[:16]))
				return f
			},
			want: "public key is 16 bytes",
		},
		{
			name: "key belongs to another address",
			api: func() *fakeTurnkey {
				f := goodTurnkey()
				f.keyBody = turnkeyKeyBody("ED25519", base64.StdEncoding.EncodeToString(otherPublic))
				return f
			},
			wantErr: soroauth.ErrSignerAddressMismatch,
		},
		{
			name: "key lookup is unauthorized",
			api: func() *fakeTurnkey {
				f := goodTurnkey()
				f.keyStatus = http.StatusForbidden
				return f
			},
			wantErr: soroauth.ErrVaultUnauthorized,
		},
		{
			name: "key does not exist",
			api: func() *fakeTurnkey {
				f := goodTurnkey()
				f.keyStatus = http.StatusNotFound
				return f
			},
			want: "key not found",
		},
		{
			name: "key response is not JSON",
			api: func() *fakeTurnkey {
				f := goodTurnkey()
				f.keyBody = "not an object"
				return f
			},
			want: "decode key response",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			api := goodTurnkey()
			if test.api != nil {
				api = test.api()
			}
			server := httptest.NewServer(api)
			defer server.Close()
			cfg := turnkeyConfig(t, server)
			if test.config != nil {
				cfg = test.config(cfg)
			}
			signer, err := NewTurnkeySigner(context.Background(), cfg)
			if err == nil {
				t.Fatalf("NewTurnkeySigner accepted the configuration, returned %v", signer)
			}
			if test.want != "" && !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q does not contain %q", err, test.want)
			}
			if test.wantErr != nil && !errors.Is(err, test.wantErr) {
				t.Fatalf("error %q does not wrap %v", err, test.wantErr)
			}
		})
	}
}

func TestTurnkeySignerSignFailsClosed(t *testing.T) {
	otherPrivate, _ := testEd25519Keypair("turnkey-failclosed-other-key")

	tests := []struct {
		name    string
		sign    func(payload []byte) any
		status  int
		want    string
		wantErr error
	}{
		{
			name: "activity failed with an error",
			sign: func([]byte) any {
				return turnkeyActivity("ACTIVITY_STATUS_FAILED", "", map[string]any{"code": "INTERNAL", "message": "boom"})
			},
			want: "activity error: INTERNAL: boom",
		},
		{
			name: "activity needs approval",
			sign: func([]byte) any {
				return turnkeyActivity("ACTIVITY_STATUS_CONSENSUS_NEEDED", "", map[string]any{"code": "POLICY_REQUIRES_APPROVAL", "message": "quorum"})
			},
			wantErr: ErrPolicyDenied,
		},
		{
			name: "activity still pending",
			sign: func([]byte) any { return turnkeyActivity("ACTIVITY_STATUS_PENDING", "", nil) },
			want: "activity not completed: ACTIVITY_STATUS_PENDING",
		},
		{
			name: "signature is not base64",
			sign: func([]byte) any { return turnkeyActivity("ACTIVITY_STATUS_COMPLETED", "%%%", nil) },
			want: "decode signature",
		},
		{
			name: "signature is the wrong length",
			sign: func([]byte) any {
				return turnkeyActivity("ACTIVITY_STATUS_COMPLETED", base64.StdEncoding.EncodeToString(make([]byte, 32)), nil)
			},
			want: "signature is 32 bytes",
		},
		{
			name: "signature is by another key",
			sign: func(payload []byte) any {
				var p [32]byte
				copy(p[:], payload)
				return turnkeyActivity("ACTIVITY_STATUS_COMPLETED", signPayload(otherPrivate, p), nil)
			},
			wantErr: soroauth.ErrSignatureMismatch,
		},
		{
			name: "activity response is not JSON",
			sign: func([]byte) any { return "not an object" },
			want: "decode activity response",
		},
		{
			name:   "server error",
			sign:   func([]byte) any { return map[string]any{"message": "unavailable"} },
			status: http.StatusServiceUnavailable,
			want:   "HTTP 503",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			api := goodTurnkey()
			server := httptest.NewServer(api)
			defer server.Close()
			signer, err := NewTurnkeySigner(context.Background(), turnkeyConfig(t, server))
			if err != nil {
				t.Fatalf("NewTurnkeySigner: %v", err)
			}
			api.signBody = test.sign
			api.signStatus = test.status

			preimage, payload, err := signertest.DefaultFixture(signer.Address())
			if err != nil {
				t.Fatalf("DefaultFixture: %v", err)
			}
			value, err := signer.Sign(context.Background(), preimage, payload)
			if err == nil {
				t.Fatalf("Sign returned %v, want a refusal", value)
			}
			if test.want != "" && !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q does not contain %q", err, test.want)
			}
			if test.wantErr != nil && !errors.Is(err, test.wantErr) {
				t.Fatalf("error %q does not wrap %v", err, test.wantErr)
			}
		})
	}
}
