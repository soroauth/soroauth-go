package conformance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// This file is the interface an independent implementation is tested through.
// The contract is a subprocess: the harness writes one Request per case to the
// program's stdin as NDJSON, closes stdin, and reads one Result per case from
// its stdout. Expected values are never sent, so an implementation cannot pass
// by echoing them. Running the program is conformance-run's job; this package
// builds the requests and grades the answers. See testdata/conformance/README.md.

// Request is one line written to an external implementation's stdin.
type Request struct {
	ID     string         `json:"id"`
	Op     string         `json:"op"`
	Inputs map[string]any `json:"inputs"`
}

// Status values of a CaseReport.
const (
	StatusPass = "pass"
	StatusFail = "fail"
)

// CaseReport is the verdict on one case.
type CaseReport struct {
	ID     string `json:"id"`
	Op     string `json:"op"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// Report is the machine-readable outcome of one run against an implementation.
// Pass is true only when every case passed and there were no protocol errors.
type Report struct {
	SchemaVersion  int          `json:"schema_version"`
	Pass           bool         `json:"pass"`
	Total          int          `json:"total"`
	Passed         int          `json:"passed"`
	Failed         int          `json:"failed"`
	Cases          []CaseReport `json:"cases"`
	ProtocolErrors []string     `json:"protocol_errors,omitempty"`
}

// opInputs names the inputs each op is defined to take. Only these are sent: a
// vector also carries expected outputs, which must not reach the implementation.
var opInputs = map[string][]string{
	OpPreimage:          {"entry_xdr_b64", "valid_until_ledger", "network_passphrase"},
	OpPayload:           {"preimage_xdr_b64"},
	OpAuthorizeWithSeed: {"entry_xdr_b64", "valid_until_ledger", "network_passphrase", "seed_hex", "for_address"},
}

// Requests resolves every case in f to the request an implementation receives.
func Requests(f *File, vectorsDir string) ([]Request, error) {
	out := make([]Request, 0, len(f.Cases))
	for _, c := range f.Cases {
		resolved, err := resolveInputs(c, vectorsDir)
		if err != nil {
			return nil, fmt.Errorf("conformance: case %q: %w", c.ID, err)
		}
		inputs := map[string]any{}
		for _, key := range opInputs[c.Op] {
			if v, ok := resolved[key]; ok {
				inputs[key] = v
			}
		}
		out = append(out, Request{ID: c.ID, Op: c.Op, Inputs: inputs})
	}
	return out, nil
}

// Grade matches an implementation's NDJSON output to the cases of f by id and
// compares each row. protocol carries failures of the run itself, such as a
// crash, and any one of them fails the report.
func Grade(f *File, vectorsDir, output string, protocol []string) Report {
	known := map[string]bool{}
	for _, c := range f.Cases {
		known[c.ID] = true
	}
	rows := map[string]Result{}
	duplicate := map[string]bool{}
	for i, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r Result
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			protocol = append(protocol, fmt.Sprintf("line %d is not a JSON result: %v", i+1, err))
			continue
		}
		if !known[r.ID] {
			protocol = append(protocol, fmt.Sprintf("line %d answers unknown case %q", i+1, r.ID))
			continue
		}
		if _, seen := rows[r.ID]; seen {
			duplicate[r.ID] = true
		}
		rows[r.ID] = r
	}

	report := Report{SchemaVersion: SchemaVersion, Total: len(f.Cases), Cases: make([]CaseReport, 0, len(f.Cases))}
	for _, c := range f.Cases {
		cr := CaseReport{ID: c.ID, Op: c.Op, Status: StatusPass}
		got, ok := rows[c.ID]
		switch {
		case !ok:
			cr.Status, cr.Reason = StatusFail, "no result for this case"
		case duplicate[c.ID]:
			cr.Status, cr.Reason = StatusFail, "more than one result for this case"
		default:
			if err := compareOne(c, got, vectorsDir); err != nil {
				cr.Status, cr.Reason = StatusFail, err.Error()
			}
		}
		if cr.Status == StatusPass {
			report.Passed++
		} else {
			report.Failed++
		}
		report.Cases = append(report.Cases, cr)
	}
	report.ProtocolErrors = protocol
	report.Pass = report.Failed == 0 && len(protocol) == 0
	return report
}

// Answer is the reference implementation of the subprocess contract: it reads
// requests from r and writes the Go library's result for each to w.
func Answer(r io.Reader, w io.Writer) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for {
		var req Request
		if err := dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("conformance: decoding request: %w", err)
		}
		// The inputs are complete, so no vector is read.
		if err := enc.Encode(runCase(Case{ID: req.ID, Op: req.Op, Input: req.Inputs}, "")); err != nil {
			return fmt.Errorf("conformance: writing result: %w", err)
		}
	}
}
