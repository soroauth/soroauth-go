package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeBundle(t *testing.T, entry, passphrase string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.json")
	_, stderr, err := runCLI(t, "bundle", "create", "--entry", entry,
		"--network", passphrase, "--valid-until", "1234567", "--out", path)
	if err != nil {
		t.Fatalf("create: %v: %s", err, stderr)
	}
	return path
}

func TestBundleRoundTrip(t *testing.T) {
	v := loadVector(t, "legacy_single_testnet")
	for name, entry := range map[string]string{"unsigned": v.UnsignedEntryXDR, "signed": v.SignedEntryXDR} {
		path := makeBundle(t, entry, v.NetworkPassphrase)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var bundle offlineBundle
		if err := json.Unmarshal(data, &bundle); err != nil {
			t.Fatal(err)
		}
		if bundle.Version != bundleVersion || len(bundle.Entries) != 1 || len(bundle.Entries[0].Payload) != 64 {
			t.Fatalf("%s: unexpected bundle: %+v", name, bundle)
		}
		stdout, _, err := runCLI(t, "bundle", "verify", "--bundle", path, "--expect-digest", bundleDigest(data))
		if err != nil || !strings.Contains(stdout, "verified") {
			t.Fatalf("%s: verify: %v: %s", name, err, stdout)
		}
	}
}

func TestBundleTamperingNamesThePart(t *testing.T) {
	v := loadVector(t, "legacy_single_testnet")
	original, err := os.ReadFile(makeBundle(t, v.SignedEntryXDR, v.NetworkPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	for part, tamper := range map[string]func(*offlineBundle){
		"format":                func(b *offlineBundle) { b.Format = "other" },
		"version":               func(b *offlineBundle) { b.Version = 2 },
		"steps":                 func(b *offlineBundle) { b.Steps = []string{"trust me"} },
		"entries[0].preimage":   func(b *offlineBundle) { b.NetworkPassphrase = "another network" },
		"entries[0].payload":    func(b *offlineBundle) { b.Entries[0].Payload = strings.Repeat("0", 64) },
		"entries[0].summary":    func(b *offlineBundle) { b.Entries[0].Summary.RootFunction = "harmless" },
		"entries[0].entry":      func(b *offlineBundle) { b.Entries[0].Entry = "AAAA" },
		"entries[0].signatures": func(b *offlineBundle) { b.ValidUntilLedger++ },
		"entries":               func(b *offlineBundle) { b.Entries = nil },
	} {
		var bundle offlineBundle
		if err := json.Unmarshal(original, &bundle); err != nil {
			t.Fatal(err)
		}
		tamper(&bundle)
		data, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "tampered.json")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, _, err := runCLI(t, "bundle", "verify", "--bundle", path)
		if ExitCode(err) != ExitVerificationFailed || !strings.Contains(stdout, "FAIL "+part+":") {
			t.Errorf("%s: exit %d, output:\n%s", part, ExitCode(err), stdout)
		}
	}
}

func TestBundleRefusals(t *testing.T) {
	v := loadVector(t, "legacy_single_testnet")
	path := makeBundle(t, v.UnsignedEntryXDR, v.NetworkPassphrase)
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"no subcommand": {nil, ExitUsageError},
		"rpc network":   {[]string{"create", "--entry", v.UnsignedEntryXDR, "--network", "rpc", "--valid-until", "1"}, ExitUsageError},
		"other expiry":  {[]string{"create", "--entry", v.SignedEntryXDR, "--network", v.NetworkPassphrase, "--valid-until", "1"}, ExitVerificationFailed},
		"wrong digest":  {[]string{"verify", "--bundle", path, "--expect-digest", "00"}, ExitVerificationFailed},
		"missing file":  {[]string{"verify", "--bundle", path + ".none"}, ExitUsageError},
	} {
		_, _, err := runCLI(t, append([]string{"bundle"}, c.args...)...)
		if ExitCode(err) != c.code {
			t.Errorf("%s: exit %d (%v), want %d", name, ExitCode(err), err, c.code)
		}
	}
}
