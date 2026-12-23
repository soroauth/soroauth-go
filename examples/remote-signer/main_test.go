package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go/remote"
)

const testToken = "test-token"

func handler(t *testing.T, limit *limiter, logs io.Writer) (http.Handler, *keypair.Full) {
	t.Helper()
	key, err := keypair.Random()
	if err != nil {
		t.Fatal(err)
	}
	return newHandler(key, testToken, limit, &logger{out: logs}), key
}

func post(h http.Handler, authorization string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, remote.Path, bytes.NewReader(body))
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRun(t *testing.T) {
	var out, logs bytes.Buffer
	if err := run(context.Background(), &out, &logs); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"allowed:", "refused: no token", "refused: outside the policy", "payload does not match"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(logs.String(), "Bearer") {
		t.Errorf("the logs carry a credential:\n%s", logs.String())
	}
}

func TestUnauthenticatedRequestsAreRefused(t *testing.T) {
	var logs bytes.Buffer
	h, _ := handler(t, newLimiter(time.Millisecond, 100), &logs)
	for _, authorization := range []string{"", "Bearer wrong", testToken, "Basic " + testToken} {
		if got := post(h, authorization, []byte("{}")).Code; got != http.StatusUnauthorized {
			t.Errorf("Authorization %q: status %d, want 401", authorization, got)
		}
	}
	if strings.Contains(logs.String(), testToken) {
		t.Error("the token reached the logs")
	}
}

func TestAnEmptyTokenAuthorizesNobody(t *testing.T) {
	log := &logger{out: io.Discard}
	h := guard(http.NotFoundHandler(), "", newLimiter(time.Second, 1), log)
	if got := post(h, "Bearer ", nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", got)
	}
}

func TestOversizedRequestIsRefused(t *testing.T) {
	h, _ := handler(t, newLimiter(time.Millisecond, 100), io.Discard)
	body := bytes.Repeat([]byte("x"), maxBodyBytes+1)
	if got := post(h, "Bearer "+testToken, body).Code; got != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", got)
	}
}

func TestRateIsBounded(t *testing.T) {
	now := time.Unix(0, 0)
	limit := newLimiter(time.Second, 2)
	limit.now = func() time.Time { return now }
	h, _ := handler(t, limit, io.Discard)
	status := func() int { return post(h, "Bearer "+testToken, []byte("{}")).Code }

	status()
	status()
	if got := status(); got != http.StatusTooManyRequests {
		t.Fatalf("third request in the same instant: status %d, want 429", got)
	}
	now = now.Add(time.Second)
	if got := status(); got == http.StatusTooManyRequests {
		t.Fatal("no token was refilled after a second")
	}
}

func TestMismatchedDigestIsRefused(t *testing.T) {
	h, key := handler(t, newLimiter(time.Millisecond, 100), io.Discard)
	body, err := mismatchedRequest(key.Address())
	if err != nil {
		t.Fatal(err)
	}
	w := post(h, "Bearer "+testToken, body)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "payload does not match") {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
}

func TestPolicyRefusals(t *testing.T) {
	policy := policySigner{
		network:  xdr.Hash(network.ID(network.TestNetworkPassphrase)),
		contract: contractID,
		function: "approve",
	}
	preimage := func(passphrase string, inv xdr.SorobanAuthorizedInvocation) xdr.HashIdPreimage {
		return xdr.HashIdPreimage{
			Type: xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorizationWithAddress,
			SorobanAuthorizationWithAddress: &xdr.HashIdPreimageSorobanAuthorizationWithAddress{
				NetworkId:  xdr.Hash(network.ID(passphrase)),
				Invocation: inv,
			},
		}
	}
	if err := policy.check(preimage(network.TestNetworkPassphrase, invocation("approve"))); err != nil {
		t.Fatalf("the allowed call was refused: %v", err)
	}
	nested := invocation("approve")
	nested.SubInvocations = []xdr.SorobanAuthorizedInvocation{invocation("transfer")}
	for name, p := range map[string]xdr.HashIdPreimage{
		"other network":  preimage(network.PublicNetworkPassphrase, invocation("approve")),
		"other function": preimage(network.TestNetworkPassphrase, invocation("transfer")),
		"sub-invocation": preimage(network.TestNetworkPassphrase, nested),
		"other variant":  {},
	} {
		if err := policy.check(p); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
