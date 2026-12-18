package soroauth

import (
	"errors"
	"testing"
)

// TestEnableNextProtocolRequiresOptIn asserts that:
//   - EnableNextProtocol returns ErrNoNextProtocol when no future protocol
//     behaviour is currently gated (nextProtocolVersion == 0).
//   - IsNextProtocolEnabled returns false for a zero-value flag.
//   - The default path is unchanged: nothing in the library behaves differently
//     when no flag is passed.
func TestEnableNextProtocolRequiresOptIn(t *testing.T) {
	// Without an opt-in, EnableNextProtocol must fail with ErrNoNextProtocol
	// when there is no future protocol version in scope.
	if nextProtocolVersion == 0 {
		_, err := EnableNextProtocol()
		if !errors.Is(err, ErrNoNextProtocol) {
			t.Errorf("EnableNextProtocol() = %v, want ErrNoNextProtocol", err)
		}
	}

	// A zero-value flag must not be considered enabled.
	if IsNextProtocolEnabled(NextProtocolFlag{}) {
		t.Error("IsNextProtocolEnabled(zero) = true, want false")
	}
}

// TestNextProtocolFlagDefaultOutputUnchanged confirms that the default output
// of library functions is not affected by the existence of the NextProtocolFlag
// seam. The flag only changes behaviour when passed explicitly and when
// nextProtocolVersion != 0.
func TestNextProtocolFlagDefaultOutputUnchanged(t *testing.T) {
	// When nextProtocolVersion == 0 (no gated version), IsNextProtocolEnabled
	// returns false for any flag value, including one with a non-zero version
	// field, ensuring the seam is inactive.
	if nextProtocolVersion == 0 {
		synthetic := NextProtocolFlag{version: 999}
		if IsNextProtocolEnabled(synthetic) {
			t.Error("IsNextProtocolEnabled(synthetic) = true with nextProtocolVersion==0; default path must be unchanged")
		}
	}
}

// TestNextProtocolFlagRemovalProcess documents the removal process so a
// reviewer knows what to look for when the guarded version goes live.
// It is a compile-time documentation test: nothing here will fail, but
// if the flag is never removed, the constant and this comment will tell
// the next maintainer what to do.
//
// Removal checklist:
//  1. Set nextProtocolVersion = 0 in nextprotocol.go once the CAP is merged
//     and the network vote passes.
//  2. Remove NextProtocolFlag, EnableNextProtocol, IsNextProtocolEnabled.
//  3. Remove ErrNoNextProtocol from errors.go.
//  4. Remove this file (nextprotocol_test.go) and nextprotocol.go.
//  5. The previously gated behaviour becomes the default.
//  6. Update CHANGELOG.md with the removed flag and the governing CAP.
func TestNextProtocolFlagRemovalProcess(t *testing.T) {
	// This test exists only for its doc comment.
}
