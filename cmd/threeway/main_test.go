package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func testCorpus(t *testing.T) []caseFile {
	t.Helper()
	cases, err := loadCorpus(filepath.Join("..", "..", "testdata", "vectors"))
	if err != nil {
		t.Fatalf("loading the committed golden vectors: %v", err)
	}
	return cases
}

func TestGoResultsMatchEveryGoldenVector(t *testing.T) {
	cases := testCorpus(t)
	results := goResults(cases)
	if len(results) != len(cases) {
		t.Fatalf("got %d results for %d cases", len(results), len(cases))
	}
	matched, skipped := 0, 0
	for _, result := range results {
		switch result.Status {
		case "match":
			matched++
			var want caseFile
			for _, c := range cases {
				if c.Name == result.Name {
					want = c
					break
				}
			}
			if result.PreimageXDR != want.PreimageXDR || result.PayloadHex != want.PayloadHex {
				t.Errorf("%s: Go output differs from the recorded vector: %+v", result.Name, result)
			}
		case "skip":
			skipped++
			if result.CredentialType != "source_account" {
				t.Errorf("%s: skipped with credential_type %q, want source_account", result.Name, result.CredentialType)
			}
		default:
			t.Errorf("%s: unexpected Go result %+v", result.Name, result)
		}
	}
	if matched < 30 {
		t.Errorf("only %d golden vectors were checked by Go; expected at least 30", matched)
	}
	if skipped != 5 {
		t.Errorf("skipped %d source-account vectors, want 5", skipped)
	}
}

func TestCompareResultsAcceptsAgreement(t *testing.T) {
	cases := []caseFile{{
		Name:             "case",
		PreimageXDR:      "AAAA",
		PayloadHex:       "00ff",
		UnsignedEntryXDR: "entry",
	}}
	makeImpl := func(name string) implementation {
		return implementation{name: name, results: []implResult{{
			Name:           "case",
			Status:         "match",
			CredentialType: "address_v2",
			PreimageXDR:    "AAAA",
			PayloadHex:     "00ff",
		}}}
	}
	failures, checked, skipped := compareResults(cases, []implementation{makeImpl("go"), makeImpl("rust"), makeImpl("python")})
	if len(failures) != 0 || checked != 1 || skipped != 0 {
		t.Fatalf("agreement was not accepted: failures=%v checked=%d skipped=%d", failures, checked, skipped)
	}
}

func TestCompareResultsNamesInputsAndDifferingOutputs(t *testing.T) {
	cases := []caseFile{{
		Name:              "v2_case",
		UnsignedEntryXDR:  "AAAAunsigned",
		NetworkPassphrase: "Test SDF Network ; September 2015",
		ValidUntilLedger:  1234567,
		PreimageXDR:       "AAAAwant",
		PayloadHex:        "00ffwant",
	}}
	base := []implResult{{
		Name:           "v2_case",
		Status:         "match",
		CredentialType: "address_v2",
		PreimageXDR:    "AAAAwant",
		PayloadHex:     "00ffwant",
	}}
	broken := []implResult{{
		Name:           "v2_case",
		Status:         "match",
		CredentialType: "address_v2",
		PreimageXDR:    "AAAAwant",
		PayloadHex:     "ff00broken",
	}}
	impls := []implementation{
		{name: "go", results: base},
		{name: "rust", results: base},
		{name: "python", results: broken},
	}
	failures, checked, _ := compareResults(cases, impls)
	if len(failures) != 1 || checked != 0 {
		t.Fatalf("disagreement was not caught: failures=%v checked=%d", failures, checked)
	}
	message := failures[0]
	for _, want := range []string{
		"FAIL v2_case",
		"AAAAunsigned",
		"valid_until_ledger=1234567",
		"Test SDF Network ; September 2015",
		"python payload_hex differs from the recorded value",
		"python and go disagree on payload_hex",
		"payload_hex=ff00broken",
		"payload_hex=00ffwant",
	} {
		if !strings.Contains(message, want) {
			t.Errorf("failure is missing %q:\n%s", want, message)
		}
	}
}

func TestCompareResultsRejectsSkippedAgainstComputed(t *testing.T) {
	cases := []caseFile{{Name: "c", PreimageXDR: "AAAA", PayloadHex: "00"}}
	impls := []implementation{
		{name: "go", results: []implResult{{Name: "c", Status: "match", PreimageXDR: "AAAA", PayloadHex: "00"}}},
		{name: "rust", results: []implResult{{Name: "c", Status: "skip", CredentialType: "source_account"}}},
		{name: "python", results: []implResult{{Name: "c", Status: "match", PreimageXDR: "AAAA", PayloadHex: "00"}}},
	}
	failures, _, _ := compareResults(cases, impls)
	if len(failures) != 1 || !strings.Contains(failures[0], "some implementations skipped") {
		t.Fatalf("skip/match disagreement was not caught: %v", failures)
	}
}

func TestCompareResultsRequiresEveryImplementation(t *testing.T) {
	cases := []caseFile{{Name: "c", PreimageXDR: "AAAA", PayloadHex: "00"}}
	impls := []implementation{
		{name: "go", results: []implResult{{Name: "c", Status: "match", PreimageXDR: "AAAA", PayloadHex: "00"}}},
		{name: "rust", results: nil},
		{name: "python", results: []implResult{{Name: "c", Status: "match", PreimageXDR: "AAAA", PayloadHex: "00"}}},
	}
	failures, _, _ := compareResults(cases, impls)
	if len(failures) != 1 || !strings.Contains(failures[0], "rust returned no result") {
		t.Fatalf("missing result was not caught: %v", failures)
	}
}

func TestInjectedDefectFailsTheOracle(t *testing.T) {
	cases := testCorpus(t)
	results := goResults(cases)
	impls := []implementation{
		{name: "go", results: results},
		{name: "rust", results: results},
		{name: "python", results: results},
	}
	if err := applyDefect(impls, "python"); err != nil {
		t.Fatalf("applying the injected defect: %v", err)
	}
	failures, _, _ := compareResults(cases, impls)
	if len(failures) == 0 {
		t.Fatal("a deliberately corrupted python output did not fail the oracle")
	}
	if !strings.Contains(failures[0], "python") || !strings.Contains(failures[0], "input:") {
		t.Errorf("failure does not name python and the input:\n%s", failures[0])
	}
}
