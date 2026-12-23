// Package signertest is the conformance suite for soroauth.Signer
// implementations.
//
// A Signer receives an xdr.HashIdPreimage by value, but that struct contains
// pointers and slices. A signer that writes through them mutates the caller's
// entry; a signer that stores them keeps the signing material alive after Sign
// returns. Both break the interface contract even though the compiler accepts
// them. Verify and Check detect both: the preimage is compared byte-for-byte
// and structurally after Sign, and a finalizer probe proves that the preimage's
// objects become collectible once Sign returns.
//
// The checks call Sign twice with valid fixtures: once to observe mutation and
// once to observe retention. A signer used with the suite must be safe to call
// more than once, which the Signer interface already requires in normal use.
package signertest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
	"github.com/soroauth/soroauth-go/internal/xdrcopy"
)

const (
	// defaultAddress is a valid G… address used only when the signer under
	// test reports no parseable address. It is a public test value, never
	// funded.
	defaultAddress = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
	// defaultValidUntil is a fixed expiration ledger, matching the golden
	// vectors' style of fixed inputs.
	defaultValidUntil = uint32(1234567)
	// retentionTimeout bounds how long the finalizer probe waits for GC to
	// prove the preimage is unreachable.
	retentionTimeout = 2 * time.Second
)

// DefaultFixture returns a valid address-bound preimage and its payload for
// address. A signer that needs an assertion or other input bound to the
// payload can build it from these values before calling CheckWithPreimage.
func DefaultFixture(address string) (xdr.HashIdPreimage, [32]byte, error) {
	var zero xdr.HashIdPreimage

	parsed, err := soroauth.ParseAddress(address)
	if err != nil {
		parsed, err = soroauth.ParseAddress(defaultAddress)
		if err != nil {
			return zero, [32]byte{}, fmt.Errorf("soroauth: signertest: parsing fallback address: %w", err)
		}
	}

	contractID := xdr.ContractId(sha256.Sum256([]byte("soroauth-signertest-contract")))
	subContractID := xdr.ContractId(sha256.Sum256([]byte("soroauth-signertest-subcontract")))
	argBytes := xdr.ScBytes(append([]byte("soroauth-signertest-arg"), make([]byte, 8)...))

	invocation := xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{
					Type:       xdr.ScAddressTypeScAddressTypeContract,
					ContractId: &contractID,
				},
				FunctionName: xdr.ScSymbol("transfer"),
				Args: []xdr.ScVal{
					{Type: xdr.ScValTypeScvBytes, Bytes: &argBytes},
				},
			},
		},
		SubInvocations: []xdr.SorobanAuthorizedInvocation{
			{
				Function: xdr.SorobanAuthorizedFunction{
					Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
					ContractFn: &xdr.InvokeContractArgs{
						ContractAddress: xdr.ScAddress{
							Type:       xdr.ScAddressTypeScAddressTypeContract,
							ContractId: &subContractID,
						},
						FunctionName: xdr.ScSymbol("check"),
						Args:         []xdr.ScVal{{Type: xdr.ScValTypeScvU32, U32: u32ptr(7)}},
					},
				},
			},
		},
	}

	entry := xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{
			Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2,
			AddressV2: &xdr.SorobanAddressCredentials{
				Address:                   parsed,
				Nonce:                     xdr.Int64(7),
				SignatureExpirationLedger: xdr.Uint32(defaultValidUntil),
			},
		},
		RootInvocation: invocation,
	}

	preimage, err := soroauth.Preimage(entry, defaultValidUntil, network.TestNetworkPassphrase)
	if err != nil {
		return zero, [32]byte{}, fmt.Errorf("soroauth: signertest: building fixture preimage: %w", err)
	}
	payload, err := soroauth.Payload(preimage)
	if err != nil {
		return zero, [32]byte{}, fmt.Errorf("soroauth: signertest: hashing fixture preimage: %w", err)
	}
	return preimage, payload, nil
}

func u32ptr(v uint32) *xdr.Uint32 {
	u := xdr.Uint32(v)
	return &u
}

// Check runs the conformance checks against signer using a default fixture,
// and reports any failure through t. It covers both preimage mutation and
// preimage retention.
func Check(t testing.TB, signer soroauth.Signer) {
	t.Helper()
	if err := Verify(signer); err != nil {
		t.Fatal(err)
	}
}

// CheckWithPreimage runs the same checks as Check using the supplied preimage
// and payload instead of the default fixture. Use it for a signer whose
// signature input is bound to specific bytes, such as a WebAuthn assertion.
func CheckWithPreimage(t testing.TB, signer soroauth.Signer, preimage xdr.HashIdPreimage, payload [32]byte) {
	t.Helper()
	if err := VerifyWithPreimage(signer, preimage, payload); err != nil {
		t.Fatal(err)
	}
}

// Verify runs the conformance checks against signer using a default fixture and
// returns the first failure as an error.
func Verify(signer soroauth.Signer) error {
	if signer == nil {
		return fmt.Errorf("soroauth: signertest: nil signer")
	}
	preimage, payload, err := DefaultFixture(signer.Address())
	if err != nil {
		return err
	}
	return VerifyWithPreimage(signer, preimage, payload)
}

// VerifyWithPreimage returns an error if signer mutates preimage or retains a
// reference to it after Sign returns.
func VerifyWithPreimage(signer soroauth.Signer, preimage xdr.HashIdPreimage, payload [32]byte) error {
	if signer == nil {
		return fmt.Errorf("soroauth: signertest: nil signer")
	}
	// Keep the signer reachable while GC checks whether it retained any of the
	// preimage's objects. Without this, a caller that never touches the signer
	// again could let the signer itself be collected, taking a retained
	// reference with it and hiding the violation.
	defer runtime.KeepAlive(signer)

	before, err := xdrcopy.Copy(preimage)
	if err != nil {
		return fmt.Errorf("soroauth: signertest: copying the preimage before Sign: %w", err)
	}

	if _, err := signer.Sign(context.Background(), preimage, payload); err != nil {
		return fmt.Errorf("soroauth: signertest: signer returned an error: %w", err)
	}

	after, err := xdrcopy.Copy(preimage)
	if err != nil {
		return fmt.Errorf("soroauth: signertest: copying the preimage after Sign: %w", err)
	}
	if !reflect.DeepEqual(before, after) {
		return fmt.Errorf("soroauth: signertest: signer mutated the preimage it was given")
	}
	beforeBytes, err := before.MarshalBinary()
	if err != nil {
		return fmt.Errorf("soroauth: signertest: encoding the preimage before Sign: %w", err)
	}
	afterBytes, err := after.MarshalBinary()
	if err != nil {
		return fmt.Errorf("soroauth: signertest: encoding the preimage after Sign: %w", err)
	}
	if !reflect.DeepEqual(beforeBytes, afterBytes) {
		return fmt.Errorf("soroauth: signertest: signer changed the preimage's XDR bytes")
	}

	allFinalized, err := startRetentionProbe(signer, before, payload)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(retentionTimeout)
	for {
		runtime.GC()
		select {
		case <-allFinalized:
			return nil
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("soroauth: signertest: signer retained a reference to the preimage after Sign returned")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// startRetentionProbe attaches finalizers to pointer objects inside a fresh
// deep copy of source, calls Sign, and returns a channel closed when every one
// of those objects is collected. The local copy and the target list go out of
// scope when this function returns, so only a signer that retained a reference
// can keep any object alive.
func startRetentionProbe(signer soroauth.Signer, source xdr.HashIdPreimage, payload [32]byte) (<-chan struct{}, error) {
	probe, err := xdrcopy.Copy(source)
	if err != nil {
		return nil, fmt.Errorf("soroauth: signertest: copying the preimage for retention check: %w", err)
	}

	var targets []any
	seen := make(map[uintptr]bool)
	collectFinalizerTargets(reflect.ValueOf(probe), seen, &targets)
	if len(targets) == 0 {
		return nil, fmt.Errorf("soroauth: signertest: preimage has no pointer objects to probe for retention")
	}

	allFinalized := make(chan struct{})
	var remaining atomic.Int32
	remaining.Store(int32(len(targets)))
	for _, target := range targets {
		runtime.SetFinalizer(target, func(any) {
			if remaining.Add(-1) == 0 {
				close(allFinalized)
			}
		})
	}

	if _, err := signer.Sign(context.Background(), probe, payload); err != nil {
		return nil, fmt.Errorf("soroauth: signertest: signer returned an error during retention check: %w", err)
	}
	return allFinalized, nil
}

// collectFinalizerTargets walks v and collects every pointer to an object large
// enough that the Go runtime keeps a distinct allocation for it. Pointers to
// tiny objects are skipped because the runtime's tiny allocator may not run
// finalizers for them, which would make a correct signer look like it retained
// memory.
func collectFinalizerTargets(v reflect.Value, seen map[uintptr]bool, out *[]any) {
	if !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		ptr := v.Pointer()
		if seen[ptr] {
			return
		}
		seen[ptr] = true
		if v.Type().Elem().Size() >= 24 && v.CanInterface() {
			*out = append(*out, v.Interface())
		}
		collectFinalizerTargets(v.Elem(), seen, out)
	case reflect.Interface:
		if !v.IsNil() {
			collectFinalizerTargets(v.Elem(), seen, out)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			collectFinalizerTargets(v.Field(i), seen, out)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			collectFinalizerTargets(v.Index(i), seen, out)
		}
	case reflect.Map:
		for _, key := range v.MapKeys() {
			collectFinalizerTargets(key, seen, out)
			collectFinalizerTargets(v.MapIndex(key), seen, out)
		}
	}
}
