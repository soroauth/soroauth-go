package soroauth

// NextProtocolFlag is an opaque token that enables not-yet-live protocol
// behaviour behind an explicit opt-in.
//
// The token is returned by [EnableNextProtocol] and accepted by functions
// that have a not-yet-live behaviour to gate. Functions that accept it are
// documented with "NextProtocolFlag: <what changes>".
//
// When the protocol version the flag guards goes live, the flag and every
// function parameter that accepts it are removed in the next minor release.
// The removal is a deliberate, documented breaking change. The timeline is:
//
//  1. The CAP is merged and the network votes on the upgrade.
//  2. The flag is removed from this file.
//  3. The previously gated behaviour becomes the default.
//  4. The minor-release changelog names the removed flag and the CAP.
//
// This process keeps the main path byte-identical to the current live
// protocol until the network upgrade vote passes; a caller on the live
// network that never passes the flag is never affected.
//
// There is currently one not-yet-live protocol version in scope: none.
// The seam is built and tested here so it is ready when the next CAP lands.
type NextProtocolFlag struct {
	// version is the target protocol version this flag opts in to.
	version int
}

// nextProtocolVersion is the protocol version this flag guards. It is set to
// the target version when a not-yet-live CAP is in scope, and to 0 otherwise.
// A value of 0 means no future protocol behaviour is currently gated.
const nextProtocolVersion = 0

// EnableNextProtocol returns a NextProtocolFlag for the not-yet-live protocol
// version that this build has prepared for.
//
// Passing the returned flag to a function that accepts one opts in to
// behaviour that will become the default when the guarded protocol version
// goes live. The function returns an error when nextProtocolVersion == 0,
// because there is currently no not-yet-live protocol behaviour to opt in to.
//
// This function is intentionally a no-op seam. Its value is in the lifecycle
// it establishes: when a future CAP lands, the flag is populated here rather
// than scattered across call sites.
func EnableNextProtocol() (NextProtocolFlag, error) {
	if nextProtocolVersion == 0 {
		return NextProtocolFlag{}, ErrNoNextProtocol
	}
	return NextProtocolFlag{version: nextProtocolVersion}, nil
}

// IsNextProtocolEnabled reports whether f is a valid opt-in for the current
// not-yet-live protocol version. It returns false for a zero-value flag and
// when no future protocol behaviour is in scope.
func IsNextProtocolEnabled(f NextProtocolFlag) bool {
	return nextProtocolVersion != 0 && f.version == nextProtocolVersion
}
