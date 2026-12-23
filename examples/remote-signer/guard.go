package main

// What this example puts around remote.Server: caller authentication, size and
// rate bounds, structured logs, and a signing policy. The protocol itself,
// including the digest check, stays in package remote.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
)

// maxBodyBytes is far above the size of a single-invocation preimage and far
// below remote.MaxRequestBytes.
const maxBodyBytes = 64 << 10

// limiter is a token bucket shared by all authenticated callers: one request
// per interval on average, with up to burst at once.
type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	burst    int
	next     time.Time // when the bucket is full again
	now      func() time.Time
}

func newLimiter(interval time.Duration, burst int) *limiter {
	return &limiter{interval: interval, burst: burst, now: time.Now}
}

func (l *limiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	next := l.next
	if next.Before(now) {
		next = now
	}
	if next.Sub(now) > time.Duration(l.burst-1)*l.interval {
		return false
	}
	l.next = next.Add(l.interval)
	return true
}

// logger writes one JSON object per line.
type logger struct {
	mu  sync.Mutex
	out io.Writer
}

func (l *logger) event(msg string, fields map[string]any) {
	fields["msg"] = msg
	fields["time"] = time.Now().UTC().Format(time.RFC3339Nano)
	l.mu.Lock()
	defer l.mu.Unlock()
	// A failed log write must not change the answer to the caller.
	_ = json.NewEncoder(l.out).Encode(fields)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// guard authenticates, then rate limits, then bounds the body, and logs one
// line per request. The token and the request body are never logged.
func guard(next http.Handler, token string, limit *limiter, log *logger) http.Handler {
	// Comparing digests keeps the comparison constant-time for any length.
	want := sha256.Sum256([]byte("Bearer " + token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			log.event("request", map[string]any{"method": r.Method, "path": r.URL.Path,
				"remote": r.RemoteAddr, "status": rec.status})
		}()

		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if token == "" || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			rec.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(rec, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !limit.allow() {
			rec.Header().Set("Retry-After", "1")
			http.Error(rec, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(rec, r.Body, maxBodyBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(rec, "request too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(rec, "cannot read the request", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(rec, r)
	})
}

// policySigner is the refusal path: it signs only one function on one contract
// on one network, with no sub-invocations, and refuses everything else.
type policySigner struct {
	soroauth.Signer
	network  xdr.Hash
	contract xdr.ContractId
	function xdr.ScSymbol
	log      *logger
}

var errRefused = errors.New("refused by signing policy")

func (p policySigner) check(preimage xdr.HashIdPreimage) error {
	var (
		network    xdr.Hash
		invocation xdr.SorobanAuthorizedInvocation
	)
	switch {
	case preimage.SorobanAuthorization != nil:
		network = preimage.SorobanAuthorization.NetworkId
		invocation = preimage.SorobanAuthorization.Invocation
	case preimage.SorobanAuthorizationWithAddress != nil:
		network = preimage.SorobanAuthorizationWithAddress.NetworkId
		invocation = preimage.SorobanAuthorizationWithAddress.Invocation
	default:
		return fmt.Errorf("%w: not a Soroban authorization", errRefused)
	}
	if network != p.network {
		return fmt.Errorf("%w: wrong network", errRefused)
	}
	call := invocation.Function.ContractFn
	if call == nil || call.ContractAddress.ContractId == nil ||
		*call.ContractAddress.ContractId != p.contract || call.FunctionName != p.function {
		return fmt.Errorf("%w: only %s on the allowed contract is signed", errRefused, p.function)
	}
	// An allowed root can carry any sub-call, so none is accepted.
	if len(invocation.SubInvocations) != 0 {
		return fmt.Errorf("%w: sub-invocations are not allowed", errRefused)
	}
	return nil
}

// Sign implements soroauth.Signer.
func (p policySigner) Sign(ctx context.Context, preimage xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
	if err := p.check(preimage); err != nil {
		p.log.event("signing refused", map[string]any{"reason": err.Error(), "payload": fmt.Sprintf("%x", payload)})
		return xdr.ScVal{}, err
	}
	return p.Signer.Sign(ctx, preimage, payload)
}

// bearer adds the caller's token to every request the client signer sends.
type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}
