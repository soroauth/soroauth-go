package fireblocks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/signertest"
)

// fakeFireblocks is a Fireblocks API whose vault-account and transaction
// responses are set per test, so each refusal path is reached on its own.
type fakeFireblocks struct {
	accountStatus int
	accountBody   any
	submitStatus  int
	submitBody    any
	pollBody      any
}

func (f *fakeFireblocks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/vault/accounts/vault-1":
		if f.accountStatus != 0 {
			w.WriteHeader(f.accountStatus)
		}
		_ = json.NewEncoder(w).Encode(f.accountBody)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/transactions":
		if f.submitStatus != 0 {
			w.WriteHeader(f.submitStatus)
		}
		_ = json.NewEncoder(w).Encode(f.submitBody)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/transactions/tx-1":
		_ = json.NewEncoder(w).Encode(f.pollBody)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/transactions/tx-1/cancel":
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

const fireblocksFixtureLabel = "fireblocks-failclosed-key"

func fireblocksAccountBody(assetID, address string) any {
	return map[string]any{
		"id":     "vault-1",
		"assets": []map[string]any{{"id": "BTC", "address": ""}, {"id": assetID, "address": address}},
	}
}

func goodFireblocks(t *testing.T) *fakeFireblocks {
	t.Helper()
	_, public := testEd25519Keypair(fireblocksFixtureLabel)
	return &fakeFireblocks{
		accountBody: fireblocksAccountBody("XLM", testAddressForPublicKey(t, public)),
		submitBody:  map[string]any{"id": "tx-1", "status": "SUBMITTED"},
	}
}

func fireblocksConfig(t *testing.T, server *httptest.Server) FireblocksConfig {
	t.Helper()
	_, public := testEd25519Keypair(fireblocksFixtureLabel)
	return FireblocksConfig{
		BaseURL:         server.URL,
		APIKey:          "api-key",
		PrivateKey:      base64.StdEncoding.EncodeToString(testEd25519PrivateKey("fireblocks-failclosed-api-key")),
		VaultAccountID:  "vault-1",
		AssetID:         "XLM",
		Address:         testAddressForPublicKey(t, public),
		HTTPClient:      server.Client(),
		ApprovalTimeout: 10 * time.Second,
	}
}

func TestNewFireblocksSignerFailsClosed(t *testing.T) {
	_, otherPublic := testEd25519Keypair("fireblocks-failclosed-other-key")

	tests := []struct {
		name    string
		api     func(*fakeFireblocks)
		config  func(*FireblocksConfig)
		want    string
		wantErr error
	}{
		{name: "relative base URL", config: func(c *FireblocksConfig) { c.BaseURL = "/v1" }, want: "must be absolute"},
		{name: "unparseable base URL", config: func(c *FireblocksConfig) { c.BaseURL = "http://[::1" }, want: "parsing base URL"},
		{name: "API private key is not base64", config: func(c *FireblocksConfig) { c.PrivateKey = "%%%" }, want: "decode private key"},
		{
			name:   "API private key is the wrong length",
			config: func(c *FireblocksConfig) { c.PrivateKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
			want:   "private key must be 64 bytes, got 32",
		},
		{
			name:    "vault account lookup is unauthorized",
			api:     func(f *fakeFireblocks) { f.accountStatus = http.StatusUnauthorized },
			wantErr: soroauth.ErrVaultUnauthorized,
		},
		{
			name: "vault account does not exist",
			api:  func(f *fakeFireblocks) { f.accountStatus = http.StatusNotFound },
			want: "not found",
		},
		{
			name: "vault account response is not JSON",
			api:  func(f *fakeFireblocks) { f.accountBody = "not an object" },
			want: "decode vault account response",
		},
		{
			name: "asset is not in the vault account",
			api:  func(f *fakeFireblocks) { f.accountBody = fireblocksAccountBody("XLM_TEST", "") },
			want: `asset "XLM" not found`,
		},
		{
			name: "asset address is not a G account",
			api:  func(f *fakeFireblocks) { f.accountBody = fireblocksAccountBody("XLM", "not-an-address") },
			want: "decode asset address",
		},
		{
			name: "asset key belongs to another address",
			api: func(f *fakeFireblocks) {
				f.accountBody = fireblocksAccountBody("XLM", testAddressForPublicKey(t, otherPublic))
			},
			wantErr: soroauth.ErrSignerAddressMismatch,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			api := goodFireblocks(t)
			if test.api != nil {
				test.api(api)
			}
			server := httptest.NewServer(api)
			defer server.Close()
			cfg := fireblocksConfig(t, server)
			if test.config != nil {
				test.config(&cfg)
			}
			signer, err := NewFireblocksSigner(context.Background(), cfg)
			if err == nil {
				t.Fatalf("NewFireblocksSigner accepted the configuration, returned %v", signer)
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

func TestFireblocksSignerSubmitFailsClosed(t *testing.T) {
	tests := []struct {
		name    string
		api     func(*fakeFireblocks)
		want    string
		wantErr error
	}{
		{
			name: "submit is rejected by the API",
			api: func(f *fakeFireblocks) {
				f.submitStatus = http.StatusInternalServerError
				f.submitBody = map[string]any{"message": "internal"}
			},
			want: "HTTP 500",
		},
		{
			name:    "submit is unauthorized",
			api:     func(f *fakeFireblocks) { f.submitStatus = http.StatusForbidden },
			wantErr: soroauth.ErrVaultUnauthorized,
		},
		{
			name: "submit response is not JSON",
			api:  func(f *fakeFireblocks) { f.submitBody = "not an object" },
			want: "decode transaction response",
		},
		{
			name: "submit returns no transaction ID",
			api:  func(f *fakeFireblocks) { f.submitBody = map[string]any{"status": "SUBMITTED"} },
			want: "no transaction ID returned",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			api := goodFireblocks(t)
			server := httptest.NewServer(api)
			defer server.Close()
			signer, err := NewFireblocksSigner(context.Background(), fireblocksConfig(t, server))
			if err != nil {
				t.Fatalf("NewFireblocksSigner: %v", err)
			}
			test.api(api)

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

// TestFireblocksSignerRefusesACompletedTransactionWithoutASignature is the
// failure the package's floor names: a COMPLETED transaction that carries no
// usable signature must be an error, never an empty or truncated signature.
// Each case waits for one 2-second poll tick, so they run in parallel.
func TestFireblocksSignerRefusesACompletedTransactionWithoutASignature(t *testing.T) {
	tests := []struct {
		name     string
		messages []map[string]any
		want     string
	}{
		{name: "no signed messages", messages: nil, want: "completed but no signature"},
		{name: "signature is not base64", messages: []map[string]any{{"signature": "%%%"}}, want: "decode signature"},
		{
			name:     "signature is the wrong length",
			messages: []map[string]any{{"signature": base64.StdEncoding.EncodeToString(make([]byte, 63))}},
			want:     "signature is 63 bytes",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			api := goodFireblocks(t)
			api.pollBody = map[string]any{"id": "tx-1", "status": "COMPLETED", "signedMessages": test.messages}
			server := httptest.NewServer(api)
			defer server.Close()
			signer, err := NewFireblocksSigner(context.Background(), fireblocksConfig(t, server))
			if err != nil {
				t.Fatalf("NewFireblocksSigner: %v", err)
			}
			preimage, payload, err := signertest.DefaultFixture(signer.Address())
			if err != nil {
				t.Fatalf("DefaultFixture: %v", err)
			}
			value, err := signer.Sign(context.Background(), preimage, payload)
			if err == nil {
				t.Fatalf("Sign returned %v, want a refusal", value)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q does not contain %q", err, test.want)
			}
		})
	}
}
