// Command gen-compat-doc generates docs/compatibility.md from the
// protocol compatibility matrix defined in compatmatrix.go.
//
// It is invoked by `go generate ./...` via the directive in compatmatrix.go.
// Run it whenever ArmProtocolVersion or the compatibility rules change, then
// commit the updated file. The test TestGenerateCompatibilityDocMatchesFile
// will fail if you forget.
package main

import (
	"fmt"
	"os"

	soroauth "github.com/soroauth/soroauth-go"
)

func main() {
	content := soroauth.GenerateCompatibilityDoc()
	if err := os.WriteFile("docs/compatibility.md", []byte(content), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "gen-compat-doc: writing docs/compatibility.md: %v\n", err)
		os.Exit(1)
	}
}
