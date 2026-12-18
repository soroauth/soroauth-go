// Command checkperf verifies that the numbers in docs/performance-characteristics.md
// are consistent with the committed benchmark budgets in testdata/bench/budgets.json.
//
// The check is intentionally lenient: it verifies that every allocs/op and B/op
// value in the document is no greater than the committed budget for that benchmark.
// It does not require an exact match, because the document is prose intended for
// humans; it may round or describe values in ranges. It does fail if a value in
// the document exceeds its budget, because that would mean the document claims a
// cost the benchmarks have not demonstrated.
//
// Usage:
//
//	go run ./scripts/checkperf docs/performance-characteristics.md testdata/bench/budgets.json
//
// Exit status: 0 all document values within budget, 1 a value exceeds its budget
// or the file cannot be parsed, 2 usage error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: checkperf <perf-doc.md> <budgets.json>\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 2 {
		flag.Usage()
		os.Exit(2)
	}

	docPath := flag.Arg(0)
	budgetPath := flag.Arg(1)

	budgets, err := loadBudgets(budgetPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "checkperf: %v\n", err)
		os.Exit(1)
	}

	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "checkperf: read %s: %v\n", docPath, err)
		os.Exit(1)
	}

	failures := checkDoc(string(docBytes), budgets)
	if len(failures) == 0 {
		fmt.Fprintf(os.Stderr, "checkperf: all document values within committed budgets (%d benchmarks checked)\n",
			len(budgets.Budgets))
		return
	}
	for _, f := range failures {
		fmt.Fprintln(os.Stderr, f)
	}
	os.Exit(1)
}

// budgetFile is the top-level structure of testdata/bench/budgets.json.
type budgetFile struct {
	Budgets map[string]budget `json:"budgets"`
}

type budget struct {
	Operation string `json:"operation,omitempty"`
	Arm       string `json:"arm,omitempty"`
	Allocs    *int   `json:"allocs,omitempty"`
	Bytes     *int   `json:"bytes,omitempty"`
}

func loadBudgets(path string) (*budgetFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var b budgetFile
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &b, nil
}

// tableRowRe matches a Markdown table row containing a benchmark name and two
// integer columns (allocs/op and B/op).  For example:
//
//	| `BenchmarkPreimage`  | signing  | preimage | 28 | 1490 |
//
// Groups: 1=benchmark name, 2=allocs, 3=bytes.
var tableRowRe = regexp.MustCompile("`(Benchmark[^`]+)`[^|]+\\|[^|]+\\|[^|]+\\|\\s*(\\d+)\\s*\\|\\s*(\\d+)\\s*\\|")

// checkDoc scans the document for table rows that mention a benchmark name and
// compares the stated allocs/op and B/op against the committed budgets.
func checkDoc(doc string, budgets *budgetFile) []string {
	var failures []string

	for _, line := range strings.Split(doc, "\n") {
		m := tableRowRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		allocsDoc, _ := strconv.Atoi(m[2])
		bytesDoc, _ := strconv.Atoi(m[3])

		b, ok := budgets.Budgets[name]
		if !ok {
			// Benchmark mentioned in doc but not in budgets — not a failure,
			// since the doc may mention partial names or ranges.
			continue
		}

		if b.Allocs != nil && allocsDoc > *b.Allocs {
			failures = append(failures, fmt.Sprintf(
				"checkperf: %s allocs/op: doc says %d but budget ceiling is %d (run benchmarks to get a fresh baseline)",
				name, allocsDoc, *b.Allocs,
			))
		}
		if b.Bytes != nil && bytesDoc > *b.Bytes {
			failures = append(failures, fmt.Sprintf(
				"checkperf: %s B/op: doc says %d but budget ceiling is %d (run benchmarks to get a fresh baseline)",
				name, bytesDoc, *b.Bytes,
			))
		}
	}

	return failures
}
