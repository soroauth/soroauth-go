// conformance-diff compares NDJSON emitted by a binding runner against the
// shared corpus and the Go oracle. It exits non-zero and names the binding
// and case for every disagreement.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/soroauth/soroauth-go/conformance"
)

func main() {
	binding := flag.String("binding", "", "binding name for mismatch output")
	flag.Parse()
	if *binding == "" || flag.NArg() < 2 || flag.NArg() > 3 {
		fmt.Fprintln(os.Stderr, "usage: conformance-diff -binding <name> <ndjson> <cases.json> [vectors-dir]")
		os.Exit(2)
	}
	ndjsonPath := flag.Arg(0)
	casesPath := flag.Arg(1)
	vectorsDir := "testdata/vectors"
	if flag.NArg() == 3 {
		vectorsDir = flag.Arg(2)
	}

	f, err := conformance.Load(casesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	file, err := os.Open(ndjsonPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer file.Close()

	var actual []conformance.Result
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var row conformance.Result
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			fmt.Fprintf(os.Stderr, "binding=%s: invalid NDJSON: %v\n", *binding, err)
			os.Exit(1)
		}
		actual = append(actual, row)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fails, err := conformance.DiffBinding(*binding, f, vectorsDir, actual)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, fail := range fails {
		fmt.Fprintln(os.Stderr, fail)
	}
	if len(fails) > 0 {
		os.Exit(1)
	}
	fmt.Printf("binding=%s: all %d shared corpus cases matched\n", *binding, len(f.Cases))
}
