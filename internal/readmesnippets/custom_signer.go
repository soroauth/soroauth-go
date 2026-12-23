package readmesnippets

import (
	"context"
	"crypto/ed25519"
	"fmt"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
)

// ExampleSigner is the minimal, complete soroauth.Signer that
// docs/adding-a-signer.md points to: the three things the interface asks for —
// a stable Address, a cancellation check, and a self-verified signature — and
// nothing else.
//
// It is not a replacement for soroauth.NewEd25519Signer; it exists so a new
// adapter can start from a whole implementation instead of the prose. Its
// conformance is proved by custom_signer_conformance_test.go in the repository
// root, which is what keeps this documented example from drifting out of the
// interface.
type ExampleSigner struct {
	kp *keypair.Full
}

// NewExampleSigner returns an ExampleSigner over kp.
func NewExampleSigner(kp *keypair.Full) *ExampleSigner {
	return &ExampleSigner{kp: kp}
}

// Address returns the G… account address this signer signs for. It must not
// change between calls: AuthorizeEntry compares it to a credential node's
// address, and a signer that moved would write onto the wrong node.
func (s *ExampleSigner) Address() string {
	return s.kp.Address()
}

// Sign signs the Soroban payload and returns the classic account signature
// value: a vector holding one {public_key, signature} map, which is the shape
// the host decodes as AccountEd25519Signature.
//
// The context is checked first, so a cancelled call never reaches the key.
// The signature is verified before it is returned; a producer that returns an
// unverified 64-byte value would otherwise only fail on-chain, after fees.
func (s *ExampleSigner) Sign(ctx context.Context, _ xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
	if err := ctx.Err(); err != nil {
		return xdr.ScVal{}, fmt.Errorf("examplesigner: sign: %w", err)
	}
	signature, err := s.kp.Sign(payload[:])
	if err != nil {
		return xdr.ScVal{}, fmt.Errorf("examplesigner: sign: %w", err)
	}
	// Self-verification: a damaged key or a faulty backend is caught here, not
	// by the host after the fee is paid.
	if !ed25519.Verify(ed25519.PublicKey(s.rawPublicKey()), payload[:], signature) {
		return xdr.ScVal{}, fmt.Errorf("examplesigner: sign: %w", soroauth.ErrSignatureMismatch)
	}
	value, err := soroauth.Ed25519SignatureScVal(s.rawPublicKey(), signature)
	if err != nil {
		return xdr.ScVal{}, fmt.Errorf("examplesigner: sign: %w", err)
	}
	return value, nil
}

// rawPublicKey returns the 32 raw bytes behind the account address, which is
// what the signature map carries.
func (s *ExampleSigner) rawPublicKey() []byte {
	parsed, err := soroauth.ParseAddress(s.kp.Address())
	if err != nil || parsed.AccountId == nil {
		// The address came from a keypair, so this cannot happen; return nil
		// rather than panic, and the verify below reports it.
		return nil
	}
	return parsed.AccountId.Ed25519[:]
}
