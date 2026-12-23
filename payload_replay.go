package soroauth

import (
	"context"
	"fmt"
	"sync"

	"github.com/stellar/go-stellar-sdk/xdr"
)

type payloadReservation struct {
	evicts      [32]byte
	hasEviction bool
}

// PayloadReplayGuard refuses to sign a payload that is already in its
// in-flight set or bounded history.
//
// The history is process-local and FIFO: once capacity successful payloads
// are retained, the oldest completed record is evicted only when a newer
// payload successfully signs. Failed or cancelled signing does not evict an
// older record. In-flight requests also consume capacity; if all slots are
// reserved by in-flight requests and no completed record can be safely
// evicted, Sign returns ErrPayloadReplayGuardFull.
//
// This guard is useful when an upstream retry or rebuild loop should stop
// rather than produce the same signature again. Do not wrap a signer when
// legitimate re-signing of an identical payload is part of the caller's
// workflow. This process-local bounded history is not a substitute for
// nonce tracking or host replay protection.
type PayloadReplayGuard struct {
	inner    Signer
	capacity int

	mu                sync.Mutex
	signed            map[[32]byte]struct{}
	inFlight          map[[32]byte]payloadReservation
	reservedEvictions map[[32]byte]struct{}
	order             [][32]byte
}

// NewPayloadReplayGuard wraps inner with a bounded, concurrency-safe payload
// replay guard. Capacity must be positive. Payload digests, not signatures or
// key material, are retained.
func NewPayloadReplayGuard(inner Signer, capacity int) (*PayloadReplayGuard, error) {
	if inner == nil {
		return nil, fmt.Errorf("soroauth: new payload replay guard: %w", ErrMissingSigner)
	}
	if capacity < 1 {
		return nil, fmt.Errorf("soroauth: new payload replay guard: capacity must be positive")
	}
	return &PayloadReplayGuard{
		inner:             inner,
		capacity:          capacity,
		signed:            make(map[[32]byte]struct{}),
		inFlight:          make(map[[32]byte]payloadReservation),
		reservedEvictions: make(map[[32]byte]struct{}),
	}, nil
}

// Address returns the address of the wrapped signer.
func (g *PayloadReplayGuard) Address() string { return g.inner.Address() }

// IsDeterministic reports the wrapped signer's determinism.
func (g *PayloadReplayGuard) IsDeterministic() bool {
	if capabilities, ok := g.inner.(SignerCapabilities); ok {
		return capabilities.IsDeterministic()
	}
	return false
}

// IsInteractive reports whether the wrapped signer requires interaction.
func (g *PayloadReplayGuard) IsInteractive() bool {
	if capabilities, ok := g.inner.(SignerCapabilities); ok {
		return capabilities.IsInteractive()
	}
	return true
}

// IsRemote reports whether the wrapped signer is remote.
func (g *PayloadReplayGuard) IsRemote() bool {
	if capabilities, ok := g.inner.(SignerCapabilities); ok {
		return capabilities.IsRemote()
	}
	return false
}

// SupportsBatchedPresence reports whether the wrapped signer supports batched
// presence checks.
func (g *PayloadReplayGuard) SupportsBatchedPresence() bool {
	if capabilities, ok := g.inner.(SignerCapabilities); ok {
		return capabilities.SupportsBatchedPresence()
	}
	return false
}

// Sign reserves payload before calling the wrapped signer so concurrent
// identical requests cannot both reach the underlying signer. An unsuccessful
// or cancelled call releases its reservation without changing completed
// history.
func (g *PayloadReplayGuard) Sign(ctx context.Context, preimage xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
	if err := ctx.Err(); err != nil {
		return xdr.ScVal{}, fmt.Errorf("soroauth: payload replay guard sign: %w", err)
	}

	g.mu.Lock()
	if _, exists := g.signed[payload]; exists {
		g.mu.Unlock()
		return xdr.ScVal{}, fmt.Errorf("soroauth: payload replay guard sign: %w", ErrPayloadAlreadySigned)
	}
	if _, exists := g.inFlight[payload]; exists {
		g.mu.Unlock()
		return xdr.ScVal{}, fmt.Errorf("soroauth: payload replay guard sign: %w", ErrPayloadAlreadySigned)
	}

	reservation, err := g.reserveSlot()
	if err != nil {
		g.mu.Unlock()
		return xdr.ScVal{}, fmt.Errorf("soroauth: payload replay guard sign: %w", err)
	}
	g.inFlight[payload] = reservation
	g.mu.Unlock()

	signature, signErr := g.inner.Sign(ctx, preimage, payload)
	if ctxErr := ctx.Err(); ctxErr != nil {
		g.finish(payload, false)
		return xdr.ScVal{}, fmt.Errorf("soroauth: payload replay guard sign: %w", ctxErr)
	}
	if signErr != nil {
		g.finish(payload, false)
		return xdr.ScVal{}, fmt.Errorf("soroauth: payload replay guard sign: %w", signErr)
	}

	g.finish(payload, true)
	return signature, nil
}

// reserveSlot is called with g.mu held. It reserves an old completed record
// for replacement without deleting it until the new signature succeeds.
func (g *PayloadReplayGuard) reserveSlot() (payloadReservation, error) {
	occupied := len(g.signed) + len(g.inFlight) - len(g.reservedEvictions)
	if occupied < g.capacity {
		return payloadReservation{}, nil
	}

	for _, candidate := range g.order {
		if _, reserved := g.reservedEvictions[candidate]; reserved {
			continue
		}
		g.reservedEvictions[candidate] = struct{}{}
		return payloadReservation{evicts: candidate, hasEviction: true}, nil
	}
	return payloadReservation{}, ErrPayloadReplayGuardFull
}

// finish releases an in-flight reservation and records successful payloads.
func (g *PayloadReplayGuard) finish(payload [32]byte, succeeded bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	reservation := g.inFlight[payload]
	delete(g.inFlight, payload)
	if reservation.hasEviction {
		delete(g.reservedEvictions, reservation.evicts)
	}
	if !succeeded {
		return
	}
	if reservation.hasEviction {
		delete(g.signed, reservation.evicts)
		g.removeFromOrder(reservation.evicts)
	}
	g.signed[payload] = struct{}{}
	g.order = append(g.order, payload)
}

func (g *PayloadReplayGuard) removeFromOrder(payload [32]byte) {
	for i := range g.order {
		if g.order[i] != payload {
			continue
		}
		copy(g.order[i:], g.order[i+1:])
		g.order = g.order[:len(g.order)-1]
		return
	}
}

var _ Signer = (*PayloadReplayGuard)(nil)
