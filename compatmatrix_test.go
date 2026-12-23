package soroauth

import (
	"errors"
	"os"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// TestCompatibilityMatrixCellsWithRealEntries exercises every cell of the
// protocol compatibility matrix against a real authorization entry, so an
// unsupported (arm, protocol) combination returns a clear error rather than
// being silently accepted or producing an unknown verdict.
func TestCompatibilityMatrixCellsWithRealEntries(t *testing.T) {
	armToCredType := map[string]xdr.SorobanCredentialsType{
		CredentialTypeSourceAccount:        xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount,
		CredentialTypeAddress:              xdr.SorobanCredentialsTypeSorobanCredentialsAddress,
		CredentialTypeAddressV2:            xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2,
		CredentialTypeAddressWithDelegates: xdr.SorobanCredentialsTypeSorobanCredentialsAddressWithDelegates,
	}

	versions := protocolVersionsForMatrix()
	rows := CompatibilityMatrix()

	for _, row := range rows {
		credType, ok := armToCredType[row.Arm]
		if !ok {
			t.Errorf("arm %q has no credential type mapping", row.Arm)
			continue
		}
		entry := compatEntry(t, credType)

		for _, v := range versions {
			v := v
			t.Run(row.Arm+"/protocol"+itoa(v), func(t *testing.T) {
				report, err := CheckProtocolCompatibility(entry, v)
				if err != nil {
					t.Fatalf("CheckProtocolCompatibility(%s, %d) error: %v", row.Arm, v, err)
				}

				wantVerdict := row.Verdicts[v]
				if report.Verdict != wantVerdict {
					t.Errorf("verdict = %q, want %q (arm=%s, protocol=%d)",
						report.Verdict, wantVerdict, row.Arm, v)
				}

				// An unsupported combination must be refused, not silently
				// accepted: rejected and unknown verdicts must have at least
				// one finding, so a caller can read the reason.
				if report.Verdict == ProtocolVerdictRejected || report.Verdict == ProtocolVerdictUnknown {
					if len(report.Findings) == 0 {
						t.Errorf("verdict=%q but no findings; caller cannot read the reason", report.Verdict)
					}
					if report.Summary == "" {
						t.Errorf("verdict=%q but Summary is empty", report.Verdict)
					}
				}
			})
		}
	}
}

// TestCompatibilityMatrixIsGeneratedFromCode checks that the matrix rows
// track ArmProtocolVersion exactly: every arm in ArmProtocolVersion has a
// row, and every row has the right MinProtocol.
func TestCompatibilityMatrixIsGeneratedFromCode(t *testing.T) {
	rows := CompatibilityMatrix()
	seen := map[string]bool{}

	for _, row := range rows {
		if _, ok := ArmProtocolVersion[row.Arm]; !ok {
			t.Errorf("matrix row for arm %q but ArmProtocolVersion has no entry for it", row.Arm)
		}
		want := ArmProtocolVersion[row.Arm]
		if row.MinProtocol != want {
			t.Errorf("row %q MinProtocol = %d, want %d", row.Arm, row.MinProtocol, want)
		}
		seen[row.Arm] = true
	}

	for arm := range ArmProtocolVersion {
		if !seen[arm] {
			t.Errorf("ArmProtocolVersion has arm %q but CompatibilityMatrix has no row for it", arm)
		}
	}
}

// TestGenerateCompatibilityDocMatchesFile checks that the docs/compatibility.md
// file on disk matches what GenerateCompatibilityDoc produces, so the document
// never drifts from the code. Run `go generate ./...` to regenerate the file.
func TestGenerateCompatibilityDocMatchesFile(t *testing.T) {
	want := GenerateCompatibilityDoc()

	got, err := os.ReadFile("docs/compatibility.md")
	if errors.Is(err, os.ErrNotExist) {
		t.Fatal("docs/compatibility.md does not exist; run: go generate ./...")
	}
	if err != nil {
		t.Fatalf("reading docs/compatibility.md: %v", err)
	}

	if string(got) != want {
		t.Error("docs/compatibility.md is out of date; run: go generate ./...")
		// Show a brief diff hint
		gotLines := splitLines(string(got))
		wantLines := splitLines(want)
		for i := 0; i < len(gotLines) && i < len(wantLines); i++ {
			if gotLines[i] != wantLines[i] {
				t.Logf("first differing line %d:\n  got:  %q\n  want: %q", i+1, gotLines[i], wantLines[i])
				break
			}
		}
		if len(gotLines) != len(wantLines) {
			t.Logf("line count: got %d, want %d", len(gotLines), len(wantLines))
		}
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	buf := make([]byte, 0, 10)
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	if neg {
		buf = append([]byte{'-'}, buf...)
	}
	return string(buf)
}
