package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	soroauth "github.com/soroauth/soroauth-go"
)

// selfCheckVector is a byte-for-byte copy of the committed golden vector
// testdata/vectors/legacy_single_testnet.json. go:embed cannot reach a parent
// directory, so the copy lives here and TestSelfCheckVectorIsTheCommittedOne
// fails if the two differ.
//
//go:embed selfcheck_vector.json
var selfCheckVector []byte

// readiness caches the outcome of the self-verification so that probing costs
// nothing between refreshes.
type readiness struct {
	mu      sync.Mutex
	checked time.Time
	err     error
	// check performs one self-verification and now reads the clock. Both are
	// fields so a test can fail the check or move time.
	check func() error
	now   func() time.Time
}

func newReadiness() *readiness {
	return &readiness{
		check: func() error { return selfVerify(selfCheckVector) },
		now:   time.Now,
	}
}

// result returns the cached outcome, running the check again once it is older
// than interval. The first call always runs it, so the service never reports
// ready before it has answered a verification.
func (r *readiness) result(interval time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.checked.IsZero() || r.now().Sub(r.checked) >= interval {
		r.err = r.check()
		r.checked = r.now()
	}
	return r.err
}

// selfVerify takes a committed signed entry through the same decode and
// verification calls POST /verify uses, and requires a verified verdict.
func selfVerify(raw []byte) error {
	var vector struct {
		NetworkPassphrase string `json:"network_passphrase"`
		SignedEntryXDR    string `json:"signed_entry_xdr"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		return fmt.Errorf("reading the self-check vector: %w", err)
	}
	input, err := decodeEntryOrEnvelope(vector.SignedEntryXDR)
	if err != nil {
		return err
	}
	report, err := soroauth.VerifyEntry(input.entry, vector.NetworkPassphrase)
	if err != nil {
		return err
	}
	if !report.Verified() {
		return errors.New("the committed signed vector did not verify")
	}
	return nil
}

// readyzHandler answers whether this instance can serve a verification. It is
// unauthenticated, like /healthz, and never says why it failed: the reason goes
// to the log.
func (s *server) readyzHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.ready.result(s.cfg.ReadyCheckInterval); err != nil {
		s.cfg.Logger.Error("readiness self-check failed", "error", err)
		s.writeError(w, r, http.StatusServiceUnavailable, "self-verification is failing")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
}
