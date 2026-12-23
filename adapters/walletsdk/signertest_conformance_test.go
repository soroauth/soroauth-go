package walletsdk

import (
	"testing"

	"github.com/soroauth/soroauth-go/signertest"
)

func TestSignerConformsToPreimageIsolation(t *testing.T) {
	kp := testKeypair(t, "walletsdk-conformance")
	signer, err := NewSigner(kp)
	if err != nil {
		t.Fatal(err)
	}
	signertest.Check(t, signer)
}
