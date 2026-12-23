package awskms

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/soroauth/soroauth-go/signertest"
)

// signingKMS signs whatever payload KMS is asked to sign, so the conformance
// fixture's arbitrary preimage can be signed without precomputing a signature.
type signingKMS struct {
	seed []byte
}

func (f *signingKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(f.seed), in.Message)
	return &kms.SignOutput{Signature: sig}, nil
}

func TestSignerConformsToPreimageIsolation(t *testing.T) {
	seed := sha256.Sum256([]byte("awskms-conformance"))
	kp := testKeypair(t, "awskms-conformance")
	signer, err := NewSigner(kp.Address(), testKeyID, &signingKMS{seed: seed[:]})
	if err != nil {
		t.Fatal(err)
	}
	signertest.Check(t, signer)
}
