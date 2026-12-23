package signertest_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/signertest"
)

// recordingTB captures what Check and CheckWithPreimage report, so a failing
// check can be asserted on without failing the test that runs it. Fatal does
// not stop the goroutine here; both helpers return straight after calling it.
type recordingTB struct {
	testing.TB
	fatals []string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Fatal(args ...any) {
	r.fatals = append(r.fatals, fmt.Sprint(args...))
}

// failingSigner returns err from every Sign call.
func failingSigner(address string, err error) soroauth.Signer {
	return soroauth.SignerFunc(address, func(context.Context, xdr.HashIdPreimage, [32]byte) (xdr.ScVal, error) {
		return xdr.ScVal{}, err
	})
}

// failsOnSecondCallSigner succeeds once and then refuses: the suite's first
// Sign call observes mutation and its second observes retention, so this is a
// signer whose failure only the retention probe can see.
type failsOnSecondCallSigner struct {
	address string
	calls   atomic.Int32
}

func (s *failsOnSecondCallSigner) Address() string { return s.address }

func (s *failsOnSecondCallSigner) Sign(context.Context, xdr.HashIdPreimage, [32]byte) (xdr.ScVal, error) {
	if s.calls.Add(1) > 1 {
		return xdr.ScVal{}, errors.New("refusing a second signature")
	}
	return scVoid(), nil
}

// corruptingSigner writes an undefined credential arm into the preimage it is
// given. The value is shared through the preimage's pointers, so the suite's
// post-Sign copy can no longer encode it.
type corruptingSigner struct{ address string }

func (s *corruptingSigner) Address() string { return s.address }

func (s *corruptingSigner) Sign(_ context.Context, preimage xdr.HashIdPreimage, _ [32]byte) (xdr.ScVal, error) {
	if preimage.SorobanAuthorizationWithAddress != nil {
		preimage.SorobanAuthorizationWithAddress.Invocation.Function.Type = xdr.SorobanAuthorizedFunctionType(99)
	}
	return scVoid(), nil
}

func TestDefaultFixtureFallsBackForAnUnparseableAddress(t *testing.T) {
	fallback, fallbackPayload, err := signertest.DefaultFixture("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")
	if err != nil {
		t.Fatalf("DefaultFixture(default address): %v", err)
	}
	for _, address := range []string{"", "not-an-address", "MAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		address := address
		t.Run(fmt.Sprintf("%q", address), func(t *testing.T) {
			preimage, payload, err := signertest.DefaultFixture(address)
			if err != nil {
				t.Fatalf("DefaultFixture: %v", err)
			}
			if payload != fallbackPayload {
				t.Fatalf("payload %x, want the default address's fixture %x", payload, fallbackPayload)
			}
			got, err := preimage.MarshalBinary()
			if err != nil {
				t.Fatalf("encoding preimage: %v", err)
			}
			want, err := fallback.MarshalBinary()
			if err != nil {
				t.Fatalf("encoding fallback preimage: %v", err)
			}
			if string(got) != string(want) {
				t.Fatal("preimage differs from the default address's fixture")
			}
		})
	}
}

func TestVerifyRefusesANilSigner(t *testing.T) {
	if err := signertest.Verify(nil); err == nil || !strings.Contains(err.Error(), "nil signer") {
		t.Fatalf("Verify(nil) = %v, want a nil-signer error", err)
	}
	preimage, payload, err := signertest.DefaultFixture("")
	if err != nil {
		t.Fatalf("DefaultFixture: %v", err)
	}
	if err := signertest.VerifyWithPreimage(nil, preimage, payload); err == nil || !strings.Contains(err.Error(), "nil signer") {
		t.Fatalf("VerifyWithPreimage(nil) = %v, want a nil-signer error", err)
	}
}

func TestVerifyReportsEachFailurePath(t *testing.T) {
	const address = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
	refusal := errors.New("hardware wallet refused")

	tests := []struct {
		name     string
		signer   soroauth.Signer
		preimage func(t *testing.T) (xdr.HashIdPreimage, [32]byte)
		want     string
		wantErr  error
	}{
		{
			name:    "sign returns an error",
			signer:  failingSigner(address, refusal),
			want:    "signer returned an error",
			wantErr: refusal,
		},
		{
			name:   "sign fails only during the retention check",
			signer: &failsOnSecondCallSigner{address: address},
			want:   "during retention check",
		},
		{
			name:   "signer leaves the preimage unencodable",
			signer: &corruptingSigner{address: address},
			want:   "copying the preimage after Sign",
		},
		{
			name:   "preimage does not encode",
			signer: staticSigner(address),
			preimage: func(*testing.T) (xdr.HashIdPreimage, [32]byte) {
				return xdr.HashIdPreimage{Type: xdr.EnvelopeType(255)}, [32]byte{}
			},
			want: "copying the preimage before Sign",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			var err error
			if test.preimage == nil {
				err = signertest.Verify(test.signer)
			} else {
				preimage, payload := test.preimage(t)
				err = signertest.VerifyWithPreimage(test.signer, preimage, payload)
			}
			if err == nil {
				t.Fatal("Verify accepted a failing signer")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %q does not contain %q", err, test.want)
			}
			if test.wantErr != nil && !errors.Is(err, test.wantErr) {
				t.Fatalf("error %q does not wrap %v", err, test.wantErr)
			}
		})
	}
}

func TestCheckReportsFailuresThroughFatal(t *testing.T) {
	const address = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
	signer := failingSigner(address, errors.New("refused"))

	t.Run("Check", func(t *testing.T) {
		recorder := &recordingTB{TB: t}
		signertest.Check(recorder, signer)
		if len(recorder.fatals) != 1 || !strings.Contains(recorder.fatals[0], "signer returned an error") {
			t.Fatalf("Check reported %q, want one signer-error failure", recorder.fatals)
		}
	})
	t.Run("CheckWithPreimage", func(t *testing.T) {
		preimage, payload, err := signertest.DefaultFixture(address)
		if err != nil {
			t.Fatalf("DefaultFixture: %v", err)
		}
		recorder := &recordingTB{TB: t}
		signertest.CheckWithPreimage(recorder, signer, preimage, payload)
		if len(recorder.fatals) != 1 || !strings.Contains(recorder.fatals[0], "signer returned an error") {
			t.Fatalf("CheckWithPreimage reported %q, want one signer-error failure", recorder.fatals)
		}
	})
	t.Run("a passing signer reports nothing", func(t *testing.T) {
		recorder := &recordingTB{TB: t}
		signertest.Check(recorder, staticSigner(address))
		if len(recorder.fatals) != 0 {
			t.Fatalf("Check reported %q for a conforming signer", recorder.fatals)
		}
	})
}
