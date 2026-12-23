package soroauth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

func TestPayloadReplayGuardRefusesRepeatedPayload(t *testing.T) {
	kp := testKeypair(t, "soroauth-payload-replay")
	var calls atomic.Int32
	inner := SignerFunc(kp.Address(), func(_ context.Context, _ xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
		calls.Add(1)
		return scBytes(payload[:]), nil
	})
	guard, err := NewPayloadReplayGuard(inner, 2)
	if err != nil {
		t.Fatalf("NewPayloadReplayGuard: %v", err)
	}

	first := testPayload("payload-one")
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, first); err != nil {
		t.Fatalf("first signature: %v", err)
	}
	if got, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, first); !sentinelIs(err, ErrPayloadAlreadySigned) {
		t.Errorf("repeat error = %v, want ErrPayloadAlreadySigned (value %v)", err, got.Type)
	}
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, testPayload("payload-two")); err != nil {
		t.Errorf("different payload was refused: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("inner signer ran %d times, want 2", got)
	}
}

func TestPayloadReplayGuardUsesBoundedFIFOHistory(t *testing.T) {
	kp := testKeypair(t, "soroauth-payload-replay-fifo")
	fail := atomic.Bool{}
	inner := SignerFunc(kp.Address(), func(_ context.Context, _ xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
		if fail.Load() {
			return xdr.ScVal{}, errors.New("temporary signer failure")
		}
		return scBytes(payload[:]), nil
	})
	guard, err := NewPayloadReplayGuard(inner, 1)
	if err != nil {
		t.Fatalf("NewPayloadReplayGuard: %v", err)
	}

	first := testPayload("fifo-first")
	second := testPayload("fifo-second")
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, first); err != nil {
		t.Fatalf("first signature: %v", err)
	}

	fail.Store(true)
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, second); err == nil {
		t.Fatal("failing inner signer returned nil error")
	}
	fail.Store(false)
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, first); !sentinelIs(err, ErrPayloadAlreadySigned) {
		t.Errorf("failed signing evicted the prior payload: got %v, want ErrPayloadAlreadySigned", err)
	}
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, second); err != nil {
		t.Fatalf("second payload after the failure: %v", err)
	}
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, first); err != nil {
		t.Errorf("oldest payload was not evicted after a successful newer signature: %v", err)
	}
}

func TestPayloadReplayGuardSerializesDuplicateInFlightRequests(t *testing.T) {
	kp := testKeypair(t, "soroauth-payload-replay-concurrent")
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	inner := SignerFunc(kp.Address(), func(_ context.Context, _ xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
		calls.Add(1)
		close(started)
		<-release
		return scBytes(payload[:]), nil
	})
	guard, err := NewPayloadReplayGuard(inner, 2)
	if err != nil {
		t.Fatalf("NewPayloadReplayGuard: %v", err)
	}

	payload := testPayload("concurrent-repeat")
	firstDone := make(chan error, 1)
	go func() {
		_, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, payload)
		firstDone <- err
	}()
	<-started

	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, payload); !sentinelIs(err, ErrPayloadAlreadySigned) {
		t.Errorf("concurrent repeat error = %v, want ErrPayloadAlreadySigned", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Errorf("first signature: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("inner signer ran %d times, want 1", got)
	}
}

func TestPayloadReplayGuardRefusesWhenAllSlotsAreInFlight(t *testing.T) {
	kp := testKeypair(t, "soroauth-payload-replay-full")
	started := make(chan struct{})
	release := make(chan struct{})
	inner := SignerFunc(kp.Address(), func(_ context.Context, _ xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
		close(started)
		<-release
		return scBytes(payload[:]), nil
	})
	guard, err := NewPayloadReplayGuard(inner, 1)
	if err != nil {
		t.Fatalf("NewPayloadReplayGuard: %v", err)
	}

	firstDone := make(chan error, 1)
	go func() {
		_, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, testPayload("full-one"))
		firstDone <- err
	}()
	<-started
	if _, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, testPayload("full-two")); !sentinelIs(err, ErrPayloadReplayGuardFull) {
		t.Errorf("full guard error = %v, want ErrPayloadReplayGuardFull", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Errorf("first signature: %v", err)
	}
}

func TestPayloadReplayGuardConcurrentDistinctPayloads(t *testing.T) {
	kp := testKeypair(t, "soroauth-payload-replay-race")
	var calls atomic.Int32
	inner := SignerFunc(kp.Address(), func(_ context.Context, _ xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
		calls.Add(1)
		return scBytes(payload[:]), nil
	})
	guard, err := NewPayloadReplayGuard(inner, 64)
	if err != nil {
		t.Fatalf("NewPayloadReplayGuard: %v", err)
	}

	const count = 32
	start := make(chan struct{})
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		payload := testPayload(string(rune('a' + i)))
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := guard.Sign(context.Background(), xdr.HashIdPreimage{}, payload)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("distinct concurrent payload failed: %v", err)
		}
	}
	if got := calls.Load(); got != count {
		t.Errorf("inner signer ran %d times, want %d", got, count)
	}
}

func TestNewPayloadReplayGuardValidatesInputs(t *testing.T) {
	kp := testKeypair(t, "soroauth-payload-replay-input")
	inner := NewEd25519Signer(kp)
	if _, err := NewPayloadReplayGuard(nil, 1); !errors.Is(err, ErrMissingSigner) {
		t.Errorf("nil signer error = %v, want ErrMissingSigner", err)
	}
	if _, err := NewPayloadReplayGuard(inner, 0); err == nil {
		t.Error("zero capacity was accepted")
	}
}
