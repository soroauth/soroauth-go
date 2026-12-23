// Command threeway replays one committed corpus through the Go, Rust and
// Python implementations in a single run and fails on any disagreement (#787).
//
// The corpus is the committed golden vectors in testdata/vectors (or any
// directory with the same JSON case shape); nothing is generated at run time.
// Each implementation must return the same preimage XDR and payload hash for
// every case, and all three must agree with the recorded values. A divergence
// is a release blocker: the failure prints the case name, the unsigned entry
// and parameters it came from, the recorded values, and what each
// implementation computed.
//
// The Go side is computed here with the library. The Rust and Python sides are
// the existing pinned harnesses (testdata/parity-rust and
// testdata/parity-python/parity.py) invoked with --json, so there is one
// recomputation per language rather than an oracle copy that could drift.
//
// Usage:
//
//	go run ./cmd/threeway [--corpus testdata/vectors]
//
// --inject-defect corrupts one implementation's output while keeping its
// reported status: it is the negative control that proves the oracle compares
// outputs, not just exit codes. The command must then fail.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/stellar/go-stellar-sdk/xdr"

	soroauth "github.com/soroauth/soroauth-go"
)

// caseFile is the subset of a golden vector or differential case the oracle
// needs. Extra fields in the committed files are ignored on purpose: the same
// corpus files feed all three implementations unchanged.
type caseFile struct {
	Name              string `json:"name"`
	UnsignedEntryXDR  string `json:"unsigned_entry_xdr"`
	NetworkPassphrase string `json:"network_passphrase"`
	ValidUntilLedger  uint32 `json:"valid_until_ledger"`
	PreimageXDR       string `json:"preimage_xdr"`
	PayloadHex        string `json:"payload_hex"`
}

// implResult is one implementation's answer for one case, as emitted by the
// Rust and Python harnesses with --json and built here for Go.
type implResult struct {
	Name           string `json:"name"`
	Status         string `json:"status"`
	CredentialType string `json:"credential_type"`
	PreimageXDR    string `json:"preimage_xdr"`
	PayloadHex     string `json:"payload_hex"`
	Detail         string `json:"detail"`
}

// implReport is the JSON document both external harnesses print.
type implReport struct {
	Reference  string       `json:"reference"`
	SdkVersion string       `json:"sdk_version"`
	Vectors    string       `json:"vectors"`
	Results    []implResult `json:"results"`
}

// implementation is named in failures and selects the output --inject-defect
// corrupts.
type implementation struct {
	name    string
	results []implResult
}

// loadCorpus reads every *.json case in dir in name order. An empty directory
// is an error so the oracle cannot pass by checking nothing.
func loadCorpus(dir string) ([]caseFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading corpus %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("no corpus cases found in %s", dir)
	}
	cases := make([]caseFile, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, fileName := range names {
		path := filepath.Join(dir, fileName)
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		var c caseFile
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("decoding %s: %w", path, err)
		}
		if c.Name == "" {
			c.Name = strings.TrimSuffix(fileName, ".json")
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("duplicate case name %q in %s", c.Name, dir)
		}
		seen[c.Name] = true
		cases = append(cases, c)
	}
	return cases, nil
}

// credentialTypeName mirrors the names the Rust and Python harnesses print for
// the four credentials arms.
func credentialTypeName(credentials *xdr.SorobanCredentials) string {
	switch credentials.Type {
	case xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount:
		return "source_account"
	case xdr.SorobanCredentialsTypeSorobanCredentialsAddress:
		return "address"
	case xdr.SorobanCredentialsTypeSorobanCredentialsAddressV2:
		return "address_v2"
	case xdr.SorobanCredentialsTypeSorobanCredentialsAddressWithDelegates:
		return "address_with_delegates"
	default:
		return fmt.Sprintf("unknown(%d)", credentials.Type)
	}
}

// goResults computes the Go implementation's preimage and payload for every
// case, following the same skip rule as the pinned harnesses: a source-account
// entry has no preimage and is skipped loudly.
func goResults(cases []caseFile) []implResult {
	results := make([]implResult, 0, len(cases))
	for _, c := range cases {
		var entry xdr.SorobanAuthorizationEntry
		if err := xdr.SafeUnmarshalBase64(c.UnsignedEntryXDR, &entry); err != nil {
			results = append(results, implResult{
				Name:   c.Name,
				Status: "mismatch",
				Detail: fmt.Sprintf("decoding unsigned_entry_xdr: %v", err),
			})
			continue
		}
		credType := credentialTypeName(&entry.Credentials)

		preimage, err := soroauth.Preimage(entry, c.ValidUntilLedger, c.NetworkPassphrase)
		if errors.Is(err, soroauth.ErrSourceAccountCredentials) {
			if c.PreimageXDR != "" || c.PayloadHex != "" {
				results = append(results, implResult{
					Name:           c.Name,
					Status:         "mismatch",
					CredentialType: credType,
					Detail:         "source-account entry has no preimage, but the case records one",
				})
				continue
			}
			results = append(results, implResult{
				Name:           c.Name,
				Status:         "skip",
				CredentialType: credType,
				Detail:         "no recorded preimage: credential_type=source_account; cases with no preimage cannot be recomputed",
			})
			continue
		}
		if err != nil {
			results = append(results, implResult{
				Name:           c.Name,
				Status:         "mismatch",
				CredentialType: credType,
				Detail:         fmt.Sprintf("building the preimage: %v", err),
			})
			continue
		}

		preimageBytes, err := preimage.MarshalBinary()
		if err != nil {
			results = append(results, implResult{
				Name:           c.Name,
				Status:         "mismatch",
				CredentialType: credType,
				Detail:         fmt.Sprintf("marshalling the preimage: %v", err),
			})
			continue
		}
		gotPreimage := base64.StdEncoding.EncodeToString(preimageBytes)
		payload, err := soroauth.Payload(preimage)
		if err != nil {
			results = append(results, implResult{
				Name:           c.Name,
				Status:         "mismatch",
				CredentialType: credType,
				PreimageXDR:    gotPreimage,
				Detail:         fmt.Sprintf("hashing the preimage: %v", err),
			})
			continue
		}
		gotPayload := hex.EncodeToString(payload[:])

		result := implResult{
			Name:           c.Name,
			Status:         "match",
			CredentialType: credType,
			PreimageXDR:    gotPreimage,
			PayloadHex:     gotPayload,
		}
		var problems []string
		if gotPreimage != c.PreimageXDR {
			problems = append(problems, fmt.Sprintf("preimage differs\n    want %s\n     got %s", c.PreimageXDR, gotPreimage))
		}
		if gotPayload != c.PayloadHex {
			problems = append(problems, fmt.Sprintf("payload differs\n    want %s\n     got %s", c.PayloadHex, gotPayload))
		}
		if len(problems) > 0 {
			result.Status = "mismatch"
			result.Detail = strings.Join(problems, "; ")
		}
		results = append(results, result)
	}
	return results
}

// runHarness runs one external JSON harness and decodes its results. Exit
// status 1 is ordinary: the harness reports a mismatch that way and still
// prints JSON for the oracle to explain. Any other failure, or output that is
// not the JSON report, is returned as an error.
func runHarness(name string, cmd *exec.Cmd) ([]implResult, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return nil, fmt.Errorf("%s failed to run: %v\nstderr: %s", name, err, tailText(stderr.String()))
		}
	}
	var report implReport
	if jsonErr := json.Unmarshal(stdout.Bytes(), &report); jsonErr != nil {
		return nil, fmt.Errorf("%s did not emit JSON results (exit error: %v): %v\nstdout: %s\nstderr: %s",
			name, err, jsonErr, tailText(stdout.String()), tailText(stderr.String()))
	}
	if len(report.Results) == 0 {
		return nil, fmt.Errorf("%s emitted no results", name)
	}
	return report.Results, nil
}

// tailText bounds captured output so a broken harness cannot flood the log.
func tailText(text string) string {
	const limit = 4000
	if len(text) <= limit {
		return text
	}
	return "..." + text[len(text)-limit:]
}

// applyDefect corrupts the first matched output of the named implementation
// while leaving its status as "match". It is the --inject-defect negative
// control: only an oracle that compares outputs catches it.
func applyDefect(impls []implementation, target string) error {
	for i := range impls {
		if impls[i].name != target {
			continue
		}
		for j := range impls[i].results {
			if impls[i].results[j].Status != "match" {
				continue
			}
			payload := impls[i].results[j].PayloadHex
			if payload == "" {
				payload = "00"
			}
			flipped := byte('0')
			if payload[0] == '0' {
				flipped = 'f'
			}
			impls[i].results[j].PayloadHex = string(flipped) + payload[1:]
			return nil
		}
		return fmt.Errorf("cannot inject a defect into %s: it has no matched result", target)
	}
	return fmt.Errorf("unknown implementation %q to inject a defect into (want go, rust or python)", target)
}

// compareResults checks that every implementation returned a result for every
// case, that the statuses agree, and that every matched case produced the same
// preimage and payload bytes across all three implementations and the recorded
// values. It returns failures as printable lines and the number of cases
// actually checked (matched by all three).
func compareResults(cases []caseFile, impls []implementation) (failures []string, checked int, skipped int) {
	byImpl := make([]map[string]implResult, len(impls))
	for i, impl := range impls {
		byImpl[i] = make(map[string]implResult, len(impl.results))
		for _, result := range impl.results {
			byImpl[i][result.Name] = result
		}
	}

	for _, c := range cases {
		got := make([]implResult, len(impls))
		missing := false
		for i := range impls {
			result, ok := byImpl[i][c.Name]
			if !ok {
				missing = true
				failures = append(failures, fmt.Sprintf("FAIL %s: implementation %s returned no result\n%s",
					c.Name, impls[i].name, formatInputs(c)))
				continue
			}
			got[i] = result
		}
		if missing {
			continue
		}

		var problems []string
		allSkip := true
		anySkip := false
		anyBadStatus := false
		for i, result := range got {
			switch result.Status {
			case "match":
				allSkip = false
			case "skip":
				anySkip = true
			default:
				allSkip = false
				anyBadStatus = true
				problems = append(problems, fmt.Sprintf("%s reported status %q", impls[i].name, result.Status))
			}
		}
		if anyBadStatus {
			failures = append(failures, formatFailure(c, impls, got, problems))
			continue
		}

		if anySkip {
			if !allSkip {
				problems = append(problems, "some implementations skipped the case while others computed it")
			} else {
				for i := 1; i < len(got); i++ {
					if got[i].CredentialType != got[0].CredentialType {
						problems = append(problems, fmt.Sprintf("%s reports credential_type %q, %s reports %q",
							impls[i].name, got[i].CredentialType, impls[0].name, got[0].CredentialType))
					}
				}
				if c.PreimageXDR != "" || c.PayloadHex != "" {
					problems = append(problems, "all three skipped the case, but the corpus records a preimage or payload")
				}
			}
			if len(problems) > 0 {
				failures = append(failures, formatFailure(c, impls, got, problems))
				continue
			}
			skipped++
			continue
		}

		// All three report match: the outputs themselves must agree, with each
		// other and with the recorded values.
		for i, result := range got {
			if result.PreimageXDR != c.PreimageXDR {
				problems = append(problems, fmt.Sprintf("%s preimage_xdr differs from the recorded value", impls[i].name))
			}
			if result.PayloadHex != c.PayloadHex {
				problems = append(problems, fmt.Sprintf("%s payload_hex differs from the recorded value", impls[i].name))
			}
			if i == 0 {
				continue
			}
			if result.PreimageXDR != got[0].PreimageXDR {
				problems = append(problems, fmt.Sprintf("%s and %s disagree on preimage_xdr",
					impls[i].name, impls[0].name))
			}
			if result.PayloadHex != got[0].PayloadHex {
				problems = append(problems, fmt.Sprintf("%s and %s disagree on payload_hex",
					impls[i].name, impls[0].name))
			}
		}
		if len(problems) > 0 {
			failures = append(failures, formatFailure(c, impls, got, problems))
			continue
		}
		checked++
	}
	return failures, checked, skipped
}

// formatInputs renders the input fields of a case so a failure can be
// reproduced without opening the corpus file.
func formatInputs(c caseFile) string {
	return fmt.Sprintf("  input: name=%s unsigned_entry_xdr=%s valid_until_ledger=%d network_passphrase=%q\n  recorded: preimage_xdr=%s payload_hex=%s",
		c.Name, c.UnsignedEntryXDR, c.ValidUntilLedger, c.NetworkPassphrase, c.PreimageXDR, c.PayloadHex)
}

// formatFailure renders a disagreement naming the case, its inputs, the
// recorded output and every implementation's differing output.
func formatFailure(c caseFile, impls []implementation, got []implResult, problems []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "FAIL %s: %s\n", c.Name, strings.Join(problems, "; "))
	b.WriteString(formatInputs(c))
	b.WriteString("\n  outputs:")
	for i, impl := range impls {
		result := got[i]
		fmt.Fprintf(&b, "\n    %-6s status=%s credential_type=%s preimage_xdr=%s payload_hex=%s",
			impl.name, result.Status, result.CredentialType, result.PreimageXDR, result.PayloadHex)
		if result.Detail != "" {
			fmt.Fprintf(&b, " detail=%q", result.Detail)
		}
	}
	return b.String()
}

// run is the command body, written to an io.Writer for tests.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("threeway", flag.ContinueOnError)
	flags.SetOutput(stderr)
	corpusDir := flags.String("corpus", "testdata/vectors",
		"directory of committed JSON cases to replay (golden vectors or differential corpus)")
	rustDir := flags.String("rust-dir", "testdata/parity-rust",
		"directory of the pinned Rust stellar-xdr parity harness")
	pythonScript := flags.String("python-script", "testdata/parity-python/parity.py",
		"path to the pinned Python stellar-sdk parity harness")
	pythonBin := flags.String("python", "python3",
		"Python interpreter with the pinned stellar-sdk installed (CI activates .venv-parity)")
	injectDefect := flags.String("inject-defect", "",
		"negative control: corrupt this implementation's output (go, rust or python); the run must fail")
	if err := flags.Parse(args); err != nil {
		return 2
	}

	corpusAbs, err := filepath.Abs(*corpusDir)
	if err != nil {
		fmt.Fprintf(stderr, "threeway: resolving corpus path: %v\n", err)
		return 2
	}
	rustAbs, err := filepath.Abs(*rustDir)
	if err != nil {
		fmt.Fprintf(stderr, "threeway: resolving rust harness path: %v\n", err)
		return 2
	}
	pythonAbs, err := filepath.Abs(*pythonScript)
	if err != nil {
		fmt.Fprintf(stderr, "threeway: resolving python harness path: %v\n", err)
		return 2
	}

	cases, err := loadCorpus(corpusAbs)
	if err != nil {
		fmt.Fprintf(stderr, "threeway: %v\n", err)
		return 2
	}

	rustCmd := exec.Command("cargo", "run", "--locked", "--quiet", "--bin", "parity", "--",
		"--json", "--vectors", corpusAbs)
	rustCmd.Dir = rustAbs
	rustResults, err := runHarness("rust", rustCmd)
	if err != nil {
		fmt.Fprintf(stderr, "threeway: %v\n", err)
		return 1
	}

	pythonCmd := exec.Command(*pythonBin, pythonAbs, "--json", "--vectors", corpusAbs)
	pythonResults, err := runHarness("python", pythonCmd)
	if err != nil {
		fmt.Fprintf(stderr, "threeway: %v\n", err)
		return 1
	}

	impls := []implementation{
		{name: "go", results: goResults(cases)},
		{name: "rust", results: rustResults},
		{name: "python", results: pythonResults},
	}

	if *injectDefect != "" {
		if err := applyDefect(impls, *injectDefect); err != nil {
			fmt.Fprintf(stderr, "threeway: %v\n", err)
			return 2
		}
	}

	failures, checked, skipped := compareResults(cases, impls)
	for _, failure := range failures {
		fmt.Fprintln(stderr, failure)
		fmt.Fprintln(stderr)
	}

	fmt.Fprintf(stdout, "three-way parity (go, rust, python) on %s\n", corpusAbs)
	fmt.Fprintf(stdout, "three-way parity: %d matched, %d skipped, %d failed (of %d cases)\n",
		checked, skipped, len(failures), len(cases))

	if len(failures) > 0 {
		fmt.Fprintln(stderr, "Do not edit a case to make this pass. A disagreement means at least one implementation is wrong; freeze the case under testdata/differential/regressions/ and open an issue with the protocol reference (CAP-46-11, CAP-71-01, CAP-71-02).")
		return 1
	}
	if checked == 0 {
		fmt.Fprintln(stderr, "threeway: nothing was actually checked; refusing to report success")
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
