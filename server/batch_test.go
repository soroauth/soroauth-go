package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-go"
)

func batchVector(t *testing.T) (signed, unsigned string) {
	t.Helper()
	raw, err := os.ReadFile("../testdata/vectors/v2_single_testnet.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Signed   string `json:"signed_entry_xdr"`
		Unsigned string `json:"unsigned_entry_xdr"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Signed, v.Unsigned
}

func postBatch(t *testing.T, cfg config, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/verify/batch", strings.NewReader(body))
	newServer(cfg).handler().ServeHTTP(rec, req)
	return rec
}

func TestVerifyBatchOrderAndIsolation(t *testing.T) {
	signed, unsigned := batchVector(t)
	body, err := json.Marshal(batchRequest{Network: "testnet", Entries: []batchEntryItem{
		{Entry: signed},
		{Entry: "not base64!"},
		{Entry: unsigned},
		{Entry: ""},
		{Entry: signed, ValidUntilLedger: 1},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := postBatch(t, defaultConfig(), string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out batchOutput
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"verified", "error", "unsigned", "error", "error"}
	if len(out.Results) != len(want) {
		t.Fatalf("got %d results, want %d", len(out.Results), len(want))
	}
	for i, r := range out.Results {
		if r.Index != i || r.Verdict != want[i] {
			t.Errorf("result %d = index %d verdict %q (%s), want %q", i, r.Index, r.Verdict, r.Error, want[i])
		}
		if (r.Report == nil) != (want[i] == "error") {
			t.Errorf("result %d: report presence wrong", i)
		}
	}
}

func TestVerifyBatchBounds(t *testing.T) {
	cfg := defaultConfig()
	cfg.MaxBatchEntries = 1
	for name, tc := range map[string]struct {
		body string
		code int
	}{
		"over the bound": {`{"network":"testnet","entries":[{"entry":"a"},{"entry":"b"}]}`, http.StatusRequestEntityTooLarge},
		"empty":          {`{"network":"testnet","entries":[]}`, http.StatusBadRequest},
		"no network":     {`{"entries":[{"entry":"a"}]}`, http.StatusBadRequest},
		"bad json":       {`{`, http.StatusBadRequest},
	} {
		if rec := postBatch(t, cfg, tc.body); rec.Code != tc.code {
			t.Errorf("%s: status %d, want %d: %s", name, rec.Code, tc.code, rec.Body)
		}
	}
	env := map[string]string{"MAX_BATCH_ENTRIES": "7"}
	getenv := func(k string) string { return env[k] }
	got, err := loadConfig(getenv)
	if err != nil || got.MaxBatchEntries != 7 {
		t.Fatalf("MAX_BATCH_ENTRIES: %d, %v", got.MaxBatchEntries, err)
	}
	env["MAX_BATCH_ENTRIES"] = "0"
	if _, err := loadConfig(getenv); err == nil {
		t.Fatal("a zero bound must be refused")
	}
}

func TestBatchVerdictNeverCollapsesCannotCheck(t *testing.T) {
	report := func(vs ...soroauth.VerifyVerdict) soroauth.VerificationReport {
		var r soroauth.VerificationReport
		for _, v := range vs {
			r.Nodes = append(r.Nodes, soroauth.NodeVerdict{Verdict: v})
		}
		return r
	}
	v, c, u, i := soroauth.VerdictVerified, soroauth.VerdictCannotCheck, soroauth.VerdictUnsigned, soroauth.VerdictInvalid
	for _, tc := range []struct {
		report soroauth.VerificationReport
		want   string
	}{
		{report(v, c), "cannot_check"},
		{report(u, c), "cannot_check"},
		{report(c, i), "invalid"},
		{report(v, u), "unsigned"},
	} {
		if got := batchVerdict(tc.report); got != tc.want {
			t.Errorf("batchVerdict(%v) = %q, want %q", tc.report.Nodes, got, tc.want)
		}
	}
}
