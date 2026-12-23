package conformance_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-go/conformance"
)

func loadSuite(t *testing.T) (*conformance.File, []conformance.Request) {
	t.Helper()
	f, err := conformance.Load("../testdata/conformance/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	requests, err := conformance.Requests(f, "../testdata/vectors")
	if err != nil {
		t.Fatal(err)
	}
	return f, requests
}

// answers runs the reference implementation over the suite's requests.
func answers(t *testing.T, requests []conformance.Request) string {
	t.Helper()
	var in, out bytes.Buffer
	for _, r := range requests {
		if err := json.NewEncoder(&in).Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := conformance.Answer(&in, &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestGrade(t *testing.T) {
	f, requests := loadSuite(t)
	good := answers(t, requests)
	first, rest, _ := strings.Cut(good, "\n")
	for name, tc := range map[string]struct {
		output           string
		failed, protocol int
	}{
		"correct":  {good, 0, 0},
		"missing":  {rest, 1, 0},
		"repeated": {good + first, 1, 0},
		"junk":     {"not json\n{\"id\":\"nobody\"}\n" + good, 0, 2},
		"silent":   {"", len(f.Cases), 0},
	} {
		report := conformance.Grade(f, "../testdata/vectors", tc.output, nil)
		if report.Failed != tc.failed || len(report.ProtocolErrors) != tc.protocol || report.Pass != (tc.failed+tc.protocol == 0) {
			t.Errorf("%s: report = %+v", name, report)
		}
	}
}

func TestRequestsRefusesAMissingVector(t *testing.T) {
	f, _ := loadSuite(t)
	if _, err := conformance.Requests(f, "no-such-dir"); err == nil {
		t.Error("want an error")
	}
}

func TestRequestsWithholdExpectedValues(t *testing.T) {
	_, requests := loadSuite(t)
	for _, r := range requests {
		if _, ok := r.Inputs["preimage_xdr_b64"]; ok && r.Op != conformance.OpPayload {
			t.Errorf("case %s: op %s was sent the preimage it must compute", r.ID, r.Op)
		}
	}
}
