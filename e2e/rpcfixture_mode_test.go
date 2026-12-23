//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	rpc "github.com/stellar/go-stellar-sdk/protocols/rpc"

	"github.com/soroauth/soroauth-go/rpcflow/rpcfixture"
)

func TestRPCSessionReplayInitializesHarnessOffline(t *testing.T) {
	dir := t.TempDir()
	name := strings.NewReplacer("/", "__", " ", "_").Replace(t.Name())
	fixture := rpcfixture.Fixture{
		SchemaVersion: rpcfixture.SchemaVersion,
		Metadata: rpcfixture.Metadata{
			RPCVersion:        "fixture-rpc/1",
			ProtocolVersion:   29,
			NetworkPassphrase: testnetPassphrase,
			LatestLedger:      1234,
			RecordedAt:        "2026-10-21T00:00:00Z",
		},
		Exchanges: []rpcfixture.Exchange{
			{
				Method: rpc.GetVersionInfoMethodName,
				Result: json.RawMessage(`{"version":"fixture-rpc/1","protocolVersion":29}`),
			},
			{
				Method: rpc.GetNetworkMethodName,
				Params: json.RawMessage("{}"),
				Result: json.RawMessage(`{"passphrase":"Test SDF Network ; September 2015","protocolVersion":29,"friendbotUrl":"https://friendbot.invalid"}`),
			},
			{
				Method: rpc.GetHealthMethodName,
				Result: json.RawMessage(`{"status":"healthy","latestLedger":1234,"oldestLedger":1}`),
			},
			{
				Method: rpc.GetLatestLedgerMethodName,
				Result: json.RawMessage(`{"id":"fixture-ledger","protocolVersion":29,"sequence":1234}`),
			},
		},
	}
	if err := fixture.WriteFile(filepath.Join(dir, name+".json")); err != nil {
		t.Fatalf("writing fixture: %v", err)
	}
	t.Setenv(rpcReplayDirEnv, dir)

	h := newHarness(t)
	if h.url != fixtureRPCURL {
		t.Fatalf("replay URL = %q, want %q", h.url, fixtureRPCURL)
	}
	if h.passphrase != testnetPassphrase || h.protocolVersion != 29 {
		t.Fatalf("replayed network = %q / protocol %d, want testnet / 29", h.passphrase, h.protocolVersion)
	}
	if _, err := os.Stat(filepath.Join(dir, name+".json")); err != nil {
		t.Fatalf("fixture was not available during replay: %v", err)
	}
}
