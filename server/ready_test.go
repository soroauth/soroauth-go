package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func probe(s *server, path string) int {
	recorder := httptest.NewRecorder()
	s.handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	return recorder.Code
}

func TestSelfCheckVectorIsTheCommittedOne(t *testing.T) {
	committed, err := os.ReadFile("../testdata/vectors/legacy_single_testnet.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, selfCheckVector) {
		t.Fatal("server/selfcheck_vector.json differs from the committed vector: copy it again")
	}
}

func TestSelfVerify(t *testing.T) {
	if err := selfVerify(selfCheckVector); err != nil {
		t.Fatal(err)
	}
	// Another network's passphrase makes a well-formed signature invalid.
	wrong := bytes.Replace(selfCheckVector, []byte("Test SDF Network"), []byte("Test XYZ Network"), 1)
	if selfVerify(wrong) == nil {
		t.Fatal("a vector whose signature does not verify passed the self-check")
	}
}

func TestReadinessFollowsTheSelfCheckAndCachesIt(t *testing.T) {
	cfg := defaultConfig()
	s := newServer(cfg)
	now := time.Unix(1000, 0)
	calls := 0
	failure := errors.New("cannot verify")
	s.ready.now = func() time.Time { return now }
	s.ready.check = func() error { calls++; return failure }

	if got := probe(s, "/readyz"); got != http.StatusServiceUnavailable {
		t.Fatalf("readyz = %d while the self-check fails, want 503", got)
	}
	if got := probe(s, "/healthz"); got != http.StatusOK {
		t.Fatalf("healthz = %d, liveness must not depend on the self-check", got)
	}
	failure = nil
	if got := probe(s, "/readyz"); got != http.StatusServiceUnavailable || calls != 1 {
		t.Fatalf("readyz = %d after %d checks, want the cached 503 from 1", got, calls)
	}
	now = now.Add(cfg.ReadyCheckInterval)
	if got := probe(s, "/readyz"); got != http.StatusOK || calls != 2 {
		t.Fatalf("readyz = %d after %d checks, want 200 from 2", got, calls)
	}
}
