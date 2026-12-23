package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/soroauth/soroauth-go"
)

// defaultMaxBatchEntries bounds the entries one POST /verify/batch request may
// carry. A transaction carries one entry per authorizing address, so 100 is far
// above a realistic transaction while keeping the work one request can buy
// small. MAX_BATCH_ENTRIES overrides it.
const defaultMaxBatchEntries = 100

// batchVerdictError is the verdict of an entry that could not be evaluated at
// all, so it has no report. The other verdicts are the library's node verdicts.
const batchVerdictError = "error"

var errExpirationMismatch = errors.New("expiration mismatch")

type batchRequest struct {
	Network string           `json:"network"`
	Entries []batchEntryItem `json:"entries"`
}

type batchEntryItem struct {
	Entry            string `json:"entry"`
	ValidUntilLedger uint32 `json:"valid_until_ledger,omitempty"`
}

type batchResult struct {
	Index   int          `json:"index"`
	Verdict string       `json:"verdict"`
	Error   string       `json:"error,omitempty"`
	Report  *entryOutput `json:"report,omitempty"`
}

type batchOutput struct {
	Results []batchResult `json:"results"`
}

// batchVerdict summarizes one report without collapsing the verdicts into a
// boolean: the worst node decides, in the order invalid, cannot_check,
// unsigned. Anything that is not verified and matches none of those is
// cannot_check, so the summary can never fail open.
func batchVerdict(report soroauth.VerificationReport) string {
	for _, worst := range []soroauth.VerifyVerdict{soroauth.VerdictInvalid, soroauth.VerdictCannotCheck, soroauth.VerdictUnsigned} {
		for _, node := range report.Nodes {
			if node.Verdict == worst {
				return string(worst)
			}
		}
	}
	if report.Verified() {
		return string(soroauth.VerdictVerified)
	}
	return string(soroauth.VerdictCannotCheck)
}

// verifyBatchEntry evaluates one item. Every failure is scoped to the item.
func verifyBatchEntry(item batchEntryItem, passphrase string) (soroauth.VerificationReport, error) {
	var none soroauth.VerificationReport
	if item.Entry == "" {
		return none, errors.New("entry is required")
	}
	input, err := decodeEntryOrEnvelope(item.Entry)
	if err != nil {
		return none, err
	}
	if input.isEnvelope {
		return none, errors.New("a batch item must be an authorization entry; submit a transaction envelope to /verify")
	}
	report, err := soroauth.VerifyEntry(input.entry, passphrase)
	if err != nil {
		return none, fmt.Errorf("verification failed: %w", err)
	}
	if item.ValidUntilLedger != 0 && report.ValidUntilLedger != item.ValidUntilLedger {
		return none, fmt.Errorf("%w: entry carries expiration %d, but valid_until_ledger says %d",
			errExpirationMismatch, report.ValidUntilLedger, item.ValidUntilLedger)
	}
	return report, nil
}

// verifyBatchHandler serves POST /verify/batch: many entries, one verdict each,
// in the order submitted. It takes the same authentication scope, rate limit,
// concurrency slot and body cap as /verify. A request-level problem (bad JSON,
// no network, no entries, too many entries) is a 4xx; a problem with one entry
// is that entry's "error" verdict and the response is still 200.
func (s *server) verifyBatchHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	identity, ok := s.authorize(w, r, OpVerify)
	if !ok {
		return
	}
	if !s.allowRate(w, r, identity) {
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.metrics.recordLimitRejection(limitConcurrency)
		w.Header().Set("Retry-After", "1")
		s.writeError(w, r, http.StatusServiceUnavailable,
			"service is at its concurrent-request limit; retry shortly")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
	requestID := newRequestID()
	// record writes one audit record, and answers 500 when it cannot: a
	// decision the operator cannot audit must not be served.
	record := func(rec AuditRecord) bool {
		rec.RequestID = requestID
		rec.Operation = routeVerifyBatch
		if err := s.emitAudit(r.Context(), rec); err != nil {
			s.writeError(w, r, http.StatusInternalServerError, "audit record could not be written")
			return false
		}
		return true
	}
	fail := func(status int, msg string) {
		if record(AuditRecord{Decision: AuditDecisionError, EntryHash: entryDigest(""), Error: msg}) {
			s.writeError(w, r, status, msg)
		}
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.metrics.recordLimitRejection(limitBody)
			fail(http.StatusRequestEntityTooLarge,
				fmt.Sprintf("request body exceeds the %d-byte limit", s.cfg.MaxBodyBytes))
			return
		}
		fail(http.StatusBadRequest, "reading request body: "+err.Error())
		return
	}
	var req batchRequest
	if err := json.Unmarshal(body, &req); err != nil {
		fail(http.StatusBadRequest, "parsing JSON: "+err.Error())
		return
	}
	passphrase, err := resolveNetwork(req.Network)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Entries) == 0 {
		fail(http.StatusBadRequest, "entries is required")
		return
	}
	if len(req.Entries) > s.cfg.MaxBatchEntries {
		fail(http.StatusRequestEntityTooLarge,
			fmt.Sprintf("batch carries %d entries, over the %d-entry limit", len(req.Entries), s.cfg.MaxBatchEntries))
		return
	}

	out := batchOutput{Results: make([]batchResult, 0, len(req.Entries))}
	for i, item := range req.Entries {
		result := batchResult{Index: i}
		audit := AuditRecord{EntryHash: entryDigest(item.Entry)}
		report, err := verifyBatchEntry(item, passphrase)
		if err != nil {
			if errors.Is(err, errExpirationMismatch) {
				s.metrics.recordRefusal(refusalExpirationMismatch)
			}
			result.Verdict = batchVerdictError
			result.Error = err.Error()
			audit.Decision = AuditDecisionError
			audit.Error = err.Error()
		} else {
			entry := newEntryOutput(report)
			result.Report = &entry
			result.Verdict = batchVerdict(report)
			s.recordVerdicts(report)
			audit.Decision = AuditDecisionRejected
			if report.Verified() {
				audit.Decision = AuditDecisionVerified
			}
			audit.CredentialType = report.CredentialType
			audit.Address = report.Address
			audit.ValidUntilLedger = report.ValidUntilLedger
			audit.NodeCount = len(report.Nodes)
		}
		if !record(audit) {
			return
		}
		out.Results = append(out.Results, result)
	}

	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(out)
}
