//go:generate go run ./cmd/gen-compat-doc

package soroauth

import (
	"fmt"
	"sort"
	"strings"
)

// credentialArms is the ordered list of all known credential arm names, used
// to produce a deterministic matrix row order.
var credentialArms = []string{
	CredentialTypeSourceAccount,
	CredentialTypeAddress,
	CredentialTypeAddressV2,
	CredentialTypeAddressWithDelegates,
}

// protocolVersionsForMatrix returns the set of protocol versions that appear
// in ArmProtocolVersion, plus a few representative neighbours, so the
// generated matrix covers the first version each arm was rejected on, the
// version it was introduced at, and a later version that keeps it accepted.
//
// The range is derived entirely from ArmProtocolVersion so it tracks the code
// automatically; docs/compatibility.md is generated from this.
func protocolVersionsForMatrix() []int {
	seen := map[int]bool{}
	for _, v := range ArmProtocolVersion {
		if v > 1 {
			seen[v-1] = true // one before introduction: rejected
		}
		seen[v] = true   // introduction: accepted
		seen[v+1] = true // one after: still accepted
	}
	out := make([]int, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

// CompatibilityMatrixRow is one row of the protocol compatibility matrix: a
// credential arm paired with its verdict at each protocol version.
type CompatibilityMatrixRow struct {
	// Arm is the CredentialType* string for this row's credential arm.
	Arm string
	// MinProtocol is the first protocol version that accepts this arm.
	MinProtocol int
	// Verdicts maps each checked protocol version to its ProtocolVerdict.
	Verdicts map[int]ProtocolVerdict
}

// CompatibilityMatrix returns a row per credential arm, each carrying the
// verdict at every protocol version that the matrix covers.
//
// The matrix is generated from ArmProtocolVersion and the protocol rules in
// compat.go, so it tracks the code automatically. It is the same source
// docs/compatibility.md is generated from (see GenerateCompatibilityDoc).
func CompatibilityMatrix() []CompatibilityMatrixRow {
	versions := protocolVersionsForMatrix()
	rows := make([]CompatibilityMatrixRow, 0, len(credentialArms))
	for _, arm := range credentialArms {
		minProto, ok := ArmProtocolVersion[arm]
		if !ok {
			continue
		}
		rule, _ := armRuleFor(arm)
		verdicts := make(map[int]ProtocolVerdict, len(versions))
		for _, v := range versions {
			verdicts[v] = armVerdict(arm, rule, v)
		}
		rows = append(rows, CompatibilityMatrixRow{
			Arm:         arm,
			MinProtocol: minProto,
			Verdicts:    verdicts,
		})
	}
	return rows
}

// GenerateCompatibilityDoc returns the markdown content of
// docs/compatibility.md, generated from the same code that
// CheckProtocolCompatibility uses. The result is deterministic: calling it
// twice with the same ArmProtocolVersion produces the same bytes.
//
// Why this exists: the matrix, the checking code, and the documentation all
// need to agree. If the document is maintained by hand, one of them will
// drift. Generating the document from the code makes the drift impossible —
// whatever the code says is what the document says.
func GenerateCompatibilityDoc() string {
	var b strings.Builder

	b.WriteString("# Protocol Compatibility Matrix\n\n")
	b.WriteString("This document is generated from `compatmatrix.go` by `go generate ./...`.\n")
	b.WriteString("Do not edit it by hand; run `go generate` to regenerate.\n\n")
	b.WriteString("Each cell shows what `CheckProtocolCompatibility` returns for that\n")
	b.WriteString("credential arm at that protocol version:\n\n")
	b.WriteString("- **accepted** — the arm exists at that protocol and behaves as defined.\n")
	b.WriteString("- **rejected** — the protocol predates the arm; the transaction cannot be decoded.\n")
	b.WriteString("- **accepted\\*** — accepted, but with semantics that differ from an earlier protocol.\n")
	b.WriteString("- **unknown** — not decided by any cited rule.\n\n")

	versions := protocolVersionsForMatrix()
	rows := CompatibilityMatrix()

	// Header row
	b.WriteString("| Credential arm |")
	for _, v := range versions {
		fmt.Fprintf(&b, " Protocol %d |", v)
	}
	b.WriteString("\n")

	// Separator
	b.WriteString("| --- |")
	for range versions {
		b.WriteString(" --- |")
	}
	b.WriteString("\n")

	// Data rows
	for _, row := range rows {
		fmt.Fprintf(&b, "| `%s` |", row.Arm)
		for _, v := range versions {
			verdict := row.Verdicts[v]
			cell := verdictCell(verdict)
			fmt.Fprintf(&b, " %s |", cell)
		}
		b.WriteString("\n")
	}

	b.WriteString("\n")
	b.WriteString("## Sources\n\n")
	b.WriteString("- [CAP-46-11](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0046-11.md) — Soroban Authorization Framework (Protocol 20)\n")
	b.WriteString("- [CAP-71-01](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0071-01.md) — Delegated Signers (Protocol 27)\n")
	b.WriteString("- [CAP-71-02](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0071-02.md) — Address-Bound V2 Credentials (Protocol 27)\n")
	b.WriteString("\n")
	b.WriteString("The `accepted*` verdict (DifferentSemantics) means `SOROBAN_CREDENTIALS_ADDRESS`\n")
	b.WriteString("entries are accepted from Protocol 27 on, but the host additionally exposes an\n")
	b.WriteString("empty delegate list to `__check_auth` (CAP-71-01). The authorization bytes and\n")
	b.WriteString("the signature are unchanged.\n")

	return b.String()
}

func verdictCell(v ProtocolVerdict) string {
	switch v {
	case ProtocolVerdictAccepted:
		return "accepted"
	case ProtocolVerdictRejected:
		return "rejected"
	case ProtocolVerdictDifferentSemantics:
		return "accepted\\*"
	default:
		return "unknown"
	}
}
