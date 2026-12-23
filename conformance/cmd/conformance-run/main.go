// Command conformance-run is the runner for the cross-language conformance
// suite described in testdata/conformance/README.md.
//
// Usage:
//
//	conformance-run <cases.json> [vectors-dir]
//	conformance-run [-timeout 60s] <cases.json> [vectors-dir] -- <command> [args...]
//	conformance-run -answer
//
// The first form is the Go oracle: one NDJSON row per case on stdout, the
// baseline every binding's runner is diffed against. The second tests an
// external implementation: <command> is run as a subprocess, receives the
// cases on stdin and answers on stdout, and a JSON pass/fail report is printed.
// It exits 0 when everything passed, 1 on a failure and 2 when the run could
// not happen. The third answers requests with the Go library, as a reference
// implementation of that contract.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/soroauth/soroauth-go/conformance"
	"github.com/soroauth/soroauth-go/internal/conformanceexec"
)

const usage = "usage: conformance-run [-timeout d] <cases.json> [vectors-dir] [-- command args...] | conformance-run -answer"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var command []string
	external := false
	for i, a := range args {
		if a == "--" {
			args, command, external = args[:i], args[i+1:], true
			break
		}
	}

	fs := flag.NewFlagSet("conformance-run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", time.Minute, "time limit for an external implementation")
	answer := fs.Bool("answer", false, "answer requests on stdin with the Go library")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *answer {
		if err := conformance.Answer(stdin, stdout); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	args = fs.Args()
	if len(args) < 1 || len(args) > 2 || (external && len(command) == 0) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	// An error before any case ran is 1 for the oracle, as it always was, and
	// 2 for an external run, where 1 means the implementation failed.
	setupFailure := 1
	if external {
		setupFailure = 2
	}

	casesPath := args[0]
	vectorsDir := "testdata/vectors"
	if len(args) == 2 {
		vectorsDir = args[1]
	} else {
		// Default: resolve vectors-dir relative to the cases file's parent,
		// since the suite ships cases.json in testdata/conformance/.
		rel := filepath.Join(filepath.Dir(casesPath), "..", "vectors")
		if _, err := os.Stat(rel); err == nil {
			vectorsDir = rel
		}
	}

	f, err := conformance.Load(casesPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return setupFailure
	}

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if external {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		report, err := conformanceexec.Run(ctx, f, vectorsDir, command, stderr)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "writing report:", err)
			return 2
		}
		if !report.Pass {
			return 1
		}
		return 0
	}

	results, err := conformance.Run(f, vectorsDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	for _, r := range results {
		if err := enc.Encode(r); err != nil {
			fmt.Fprintln(stderr, "writing NDJSON row:", err)
			return 1
		}
	}
	return 0
}
