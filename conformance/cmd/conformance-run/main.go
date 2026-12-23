// Command conformance-run is the Go runner for the cross-language
// conformance suite described in testdata/conformance/README.md.
//
// Usage:
//
//	conformance-run <cases.json> [vectors-dir]
//
// Reads the case list and writes one NDJSON row per case to stdout. The
// output shape is pinned by the suite's README; every other binding's thin
// runner emits the same shape, so a per-binding CI job can diff its output
// against this baseline.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/soroauth/soroauth-go/conformance"
)

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

// run is main without the process boundary, so a test can assert the exit
// code and the rows written without spawning a process whose coverage would
// not count. Exit status: 0 every row written, 1 the cases could not be loaded,
// run or written, 2 usage error.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || len(args) > 3 {
		fmt.Fprintln(stderr, "usage: conformance-run <cases.json> [vectors-dir]")
		return 2
	}
	casesPath := args[1]
	vectorsDir := "testdata/vectors"
	if len(args) == 3 {
		vectorsDir = args[2]
	} else {
		// Default: resolve vectors-dir relative to the cases file's parent,
		// since the suite ships cases.json in testdata/conformance/.
		if rel := filepath.Join(filepath.Dir(casesPath), "..", "vectors"); rel != "" {
			if _, err := os.Stat(rel); err == nil {
				vectorsDir = rel
			}
		}
	}

	f, err := conformance.Load(casesPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	results, err := conformance.Run(f, vectorsDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	for _, r := range results {
		if err := enc.Encode(r); err != nil {
			fmt.Fprintln(stderr, "writing NDJSON row:", err)
			return 1
		}
	}
	return 0
}
