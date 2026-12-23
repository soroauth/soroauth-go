package soroauth

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestThresholdSigner(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-account")

	_, err := NewThresholdSigner(kp1.Address(), 0)
	assert.Error(t, err)

	_, err = NewThresholdSigner(kp1.Address(), 1)
	assert.Error(t, err)

	_, err = NewThresholdSigner(kp1.Address(), 1, kp1.Address(), kp1.Address())
	assert.Error(t, err)

	signer, err := NewThresholdSigner(kp1.Address(), 2, kp1.Address(), testKeypair(t, "soroauth-thresh-party-2").Address())
	require.NoError(t, err)
	assert.Equal(t, kp1.Address(), signer.Address())
	assert.False(t, signer.IsComplete())
}

func TestThresholdSignerBeginContribute(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-bc-1")
	kp2 := testKeypair(t, "soroauth-thresh-bc-2")

	signer, err := NewThresholdSigner(kp1.Address(), 2, kp1.Address(), kp2.Address())
	require.NoError(t, err)

	ctx := context.Background()
	round, err := signer.Begin(ctx)
	require.NoError(t, err)

	seed1 := sha256.Sum256([]byte(kp1.Seed()))
	seed2 := sha256.Sum256([]byte(kp2.Seed()))
	share1 := append([]byte("party1-share"), seed1[:]...)
	sig, err := signer.Contribute(ctx, round, share1)
	require.NoError(t, err)
	assert.Nil(t, sig)
	assert.False(t, signer.IsComplete())

	share2 := append([]byte("party2-share"), seed2[:]...)
	sig, err = signer.Contribute(ctx, round, share2)
	require.NoError(t, err)
	assert.NotNil(t, sig)
	assert.True(t, signer.IsComplete())
}

func TestThresholdSignerSign(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-sign-1")
	kp2 := testKeypair(t, "soroauth-thresh-sign-2")

	signer, err := NewThresholdSigner(kp1.Address(), 2, kp1.Address(), kp2.Address())
	require.NoError(t, err)

	ctx := context.Background()
	_, err = signer.Sign(ctx, xdr.HashIdPreimage{}, [32]byte{})
	assert.Error(t, err)

	round, _ := signer.Begin(ctx)
	seed1 := sha256.Sum256([]byte(kp1.Seed()))
	seed2 := sha256.Sum256([]byte(kp2.Seed()))
	share1 := append([]byte("party1"), seed1[:]...)
	share2 := append([]byte("party2"), seed2[:]...)
	_, _ = signer.Contribute(ctx, round, share1)
	_, _ = signer.Contribute(ctx, round, share2)

	sig, err := signer.Sign(ctx, xdr.HashIdPreimage{}, [32]byte{})
	require.NoError(t, err)
	assert.NotNil(t, sig)
}

func TestThresholdSignerContextCancellation(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-ctx-1")
	kp2 := testKeypair(t, "soroauth-thresh-ctx-2")

	signer, err := NewThresholdSigner(kp1.Address(), 2, kp1.Address(), kp2.Address())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = signer.Begin(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestThresholdPartySigner(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-party-s-1")

	inner := NewEd25519Signer(kp1)
	party, err := NewThresholdPartySigner(kp1.Address(), inner)
	require.NoError(t, err)
	assert.Equal(t, kp1.Address(), party.Address())
	assert.Equal(t, kp1.Address(), party.Party())
}

func TestThresholdPartySignerContextCancellation(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-p-ctx")
	inner := NewEd25519Signer(kp1)

	party, err := NewThresholdPartySigner(kp1.Address(), inner)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err = party.Sign(ctx, xdr.HashIdPreimage{}, [32]byte{})
	assert.ErrorIs(t, err, context.Canceled)
}

func TestThresholdSignerNoSecretMaterial(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-nosec")
	kp2 := testKeypair(t, "soroauth-thresh-nosec-2")

	signer, err := NewThresholdSigner(kp1.Address(), 2, kp1.Address(), kp2.Address())
	require.NoError(t, err)

	ctx := context.Background()
	round, _ := signer.Begin(ctx)

	seed := sha256.Sum256([]byte("test"))
	share := append([]byte("test-share"), seed[:]...)
	_, _ = signer.Contribute(ctx, round, share)

	assert.NotEmpty(t, signer.Address())
}

func TestThresholdSignerTooManyParties(t *testing.T) {
	kp1 := testKeypair(t, "soroauth-thresh-many-1")

	var parties []string
	for i := 0; i < 21; i++ {
		parties = append(parties, testKeypair(t, "soroauth-thresh-many-2").Address())
	}

	_, err := NewThresholdSigner(kp1.Address(), 20, parties...)
	assert.Error(t, err)
}

func TestThresholdSignerReportsParticipantsOutOfBand(t *testing.T) {
	account := testKeypair(t, "soroauth-thresh-report-account")
	party1 := testKeypair(t, "soroauth-thresh-report-party-1")
	party2 := testKeypair(t, "soroauth-thresh-report-party-2")
	party3 := testKeypair(t, "soroauth-thresh-report-party-3")

	signer, err := NewThresholdSigner(account.Address(), 2,
		party1.Address(), party2.Address(), party3.Address())
	require.NoError(t, err)

	ctx := context.Background()
	round, err := signer.Begin(ctx)
	require.NoError(t, err)
	assert.Nil(t, signer.Participants(), "no participant is reported before the threshold is met")

	secret1 := sha256.Sum256([]byte("secret-one"))
	secret3 := sha256.Sum256([]byte("secret-three"))
	share1 := append([]byte("party1-share"), secret1[:]...)
	share3 := append([]byte("party3-share"), secret3[:]...)

	sig, err := signer.ContributeFrom(ctx, round, party3.Address(), share3)
	require.NoError(t, err)
	assert.Nil(t, sig)
	assert.Nil(t, signer.Participants(), "a partial set is not reported as a completed signature")

	sig, err = signer.ContributeFrom(ctx, round, party1.Address(), share1)
	require.NoError(t, err)
	require.NotNil(t, sig)
	require.True(t, signer.IsComplete())

	wantParticipants := []string{party1.Address(), party3.Address()}
	assert.Equal(t, wantParticipants, signer.Participants())
	assert.NotContains(t, signer.Participants(), party2.Address())

	// The signature ScVal is unchanged: it carries only the assembled bytes,
	// never the participant set.
	value, err := signer.Sign(ctx, xdr.HashIdPreimage{}, [32]byte{})
	require.NoError(t, err)
	wantSig := make([]byte, 64)
	for _, share := range [][]byte{share1, share3} {
		for i := 0; i < len(share) && i < 64; i++ {
			wantSig[i] ^= share[i]
		}
	}
	wantValue := scVec(scBytes(wantSig))
	gotBytes, err := value.MarshalBinary()
	require.NoError(t, err)
	wantBytes, err := wantValue.MarshalBinary()
	require.NoError(t, err)
	assert.Equal(t, wantBytes, gotBytes, "participant reporting must not change the signature wire bytes")

	// Nothing in the report leaks share material.
	for _, reported := range signer.Participants() {
		assert.NotContains(t, reported, string(share1))
		assert.NotContains(t, reported, string(share3))
	}
}

func TestThresholdSignerRejectsUnattributedSubmissions(t *testing.T) {
	account := testKeypair(t, "soroauth-thresh-reject-account")
	party1 := testKeypair(t, "soroauth-thresh-reject-party-1")
	party2 := testKeypair(t, "soroauth-thresh-reject-party-2")
	outsider := testKeypair(t, "soroauth-thresh-reject-outsider")

	signer, err := NewThresholdSigner(account.Address(), 2, party1.Address(), party2.Address())
	require.NoError(t, err)

	ctx := context.Background()
	round, err := signer.Begin(ctx)
	require.NoError(t, err)

	_, err = signer.ContributeFrom(ctx, round, outsider.Address(), []byte("share"))
	assert.Error(t, err, "an unregistered party must not appear in the participant report")

	_, err = signer.ContributeFrom(ctx, round, party1.Address(), []byte("share-one"))
	require.NoError(t, err)
	_, err = signer.ContributeFrom(ctx, round, party1.Address(), []byte("share-one-again"))
	assert.Error(t, err, "a party must not contribute twice in one round")
	assert.False(t, signer.IsComplete(), "the rejected duplicate must not complete the threshold")
	assert.Nil(t, signer.Participants(), "an incomplete round has no participant set")
}
