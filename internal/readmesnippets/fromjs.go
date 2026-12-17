package readmesnippets

import (
	"context"

	"github.com/stellar/go-stellar-sdk/keypair"
	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/soroauth/soroauth-go"
)

// FromJSNamedTarget backs docs/migrating-from-js.md's target-address section.
// See SimulatedEntries's doc comment for how the snippet markers work.
func FromJSNamedTarget(ctx context.Context, entry xdr.SorobanAuthorizationEntry, signerKey *keypair.Full, account string, validUntil uint32, networkPassphrase string) (xdr.SorobanAuthorizationEntry, error) {
	// snippet:start fromjs-target
	// JS: authorizeEntry(entry, signerKey, validUntil, networkPassphrase)
	// puts the signature on the top-level node, whoever signerKey is. When
	// signerKey signs for a different account, name that account.
	signed, err := soroauth.AuthorizeEntry(ctx, entry,
		soroauth.NewEd25519Signer(signerKey), validUntil, networkPassphrase,
		soroauth.ForAddress(account))
	// snippet:end fromjs-target
	return signed, err
}

// FromJSCheckedCallback backs docs/migrating-from-js.md's callback section.
func FromJSCheckedCallback(account string, sign func(context.Context, [32]byte) (signature []byte, publicKey string, err error)) soroauth.Signer {
	// snippet:start fromjs-callback
	signer := soroauth.SignerFunc(account,
		func(ctx context.Context, _ xdr.HashIdPreimage, payload [32]byte) (xdr.ScVal, error) {
			signature, publicKey, err := sign(ctx, payload) // your wallet or KMS
			if err != nil {
				return xdr.ScVal{}, err
			}
			// authorizeEntry ran this check for you. SignerFunc does not.
			verifier, err := keypair.ParseAddress(publicKey)
			if err != nil {
				return xdr.ScVal{}, err
			}
			if err := verifier.Verify(payload[:], signature); err != nil {
				return xdr.ScVal{}, soroauth.ErrSignatureMismatch
			}
			raw, err := strkey.Decode(strkey.VersionByteAccountID, publicKey)
			if err != nil {
				return xdr.ScVal{}, err
			}
			return soroauth.Ed25519SignatureScVal(raw, signature)
		})
	// snippet:end fromjs-callback
	return signer
}
