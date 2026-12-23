package gcpkms

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"

	"github.com/soroauth/soroauth-go/signertest"
)

// signingGCPKMS signs whatever payload Cloud KMS is asked to sign, so the
// conformance fixture can be signed without a precomputed signature.
type signingGCPKMS struct {
	seed []byte
}

func (f *signingGCPKMS) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
	return &kmspb.AsymmetricSignResponse{
		Signature: ed25519.Sign(ed25519.NewKeyFromSeed(f.seed), req.GetData()),
	}, nil
}

func TestSignerConformsToPreimageIsolation(t *testing.T) {
	seed := sha256.Sum256([]byte("gcpkms-conformance"))
	kp := testKeypair(t, "gcpkms-conformance")
	signer, err := NewSigner(kp.Address(), testKeyVersion, &signingGCPKMS{seed: seed[:]})
	if err != nil {
		t.Fatal(err)
	}
	signertest.Check(t, signer)
}
