package soroauth_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// exampleCase describes how one directory under examples/ is exercised by
// TestExamplesCompileAndRun (#797). Examples are documentation that can go
// stale silently: nothing short of actually building (and, where safe,
// running) them proves they still match the current library.
//
// go build and go vet do not cross a Go module boundary on their own, so an
// example that lives in its own module (examples/opentelemetry, which keeps
// OpenTelemetry out of the library's own dependency graph) is invisible to
// `go build ./...` run from the repository root. That is why this test
// shells out to `go build` per example directory instead of relying on the
// root module's own build.
type exampleCase struct {
	// dir is the example's directory, relative to the repository root.
	dir string
	// ownModule is true when dir has its own go.mod and must be built
	// from within that directory (as "./..."), rather than as
	// "./examples/<dir>/..." of the root module.
	ownModule bool
	// goProgram is false for examples that are browser/JS demos
	// (browser-passkey, wallet-freighter): those have no go.mod or .go
	// files at all and are covered by their own npm-based test harness,
	// not by `go build`. They are still enumerated here so a newly added
	// example directory cannot silently escape this test: an
	// unclassified directory fails the registry check below.
	goProgram bool
	// needsNetwork is true for an example that must reach a real network
	// (typically Stellar testnet) to do anything useful. Those are built,
	// to catch a library change that breaks them, but never run here:
	// running them would make this test flaky on network conditions and
	// would hit testnet on every CI run.
	needsNetwork bool
	// networkReason documents, for a human reading a failure or a
	// reviewer checking the classification, why the example needs a
	// network and is therefore build-only.
	networkReason string
}

// exampleCases is the registry TestExamplesCompileAndRun walks. Every
// directory actually present under examples/ must appear here exactly
// once; see the "every example directory is registered" check below.
var exampleCases = []exampleCase{
	{
		dir:       "remote-signer",
		goProgram: true,
		// remote.NewServer / remote.NewSigner talk to each other over a
		// 127.0.0.1 TCP listener the example starts itself: no real
		// network, no testnet. Safe to run and assert exit 0.
	},
	{
		dir:           "opentelemetry",
		ownModule:     true,
		goProgram:     true,
		needsNetwork:  true,
		networkReason: "cmd/trace-transfer runs rpcflow.SignAndSubmit against Stellar testnet to produce a real trace",
	},
	{
		dir: "browser-passkey",
		// Browser/WebAuthn demo: no go.mod, no .go files. Its own
		// offline.test.mjs (via `npm test`) is its test harness.
	},
	{
		dir: "wallet-freighter",
		// Browser/Freighter demo, same shape as browser-passkey: its own
		// app.test.mjs is its test harness.
	},
}

// TestExamplesCompileAndRun builds every example under examples/, including
// the ones that live in their own Go module, and runs (asserting exit 0)
// whichever of them need no network to do something meaningful (#797).
//
// Network-dependent examples are built but never run here, which keeps this
// test informative (a library change that breaks the build is caught) and
// deterministic (no flake from a real network call in CI).
func TestExamplesCompileAndRun(t *testing.T) {
	entries, err := os.ReadDir("examples")
	if err != nil {
		t.Fatalf("read examples/: %v", err)
	}

	registered := make(map[string]bool, len(exampleCases))
	for _, c := range exampleCases {
		if registered[c.dir] {
			t.Fatalf("exampleCases: %s registered twice", c.dir)
		}
		registered[c.dir] = true
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if !registered[e.Name()] {
			t.Fatalf("examples/%s has no entry in exampleCases; register it so this test covers it (#797)", e.Name())
		}
	}

	for _, c := range exampleCases {
		t.Run(c.dir, func(t *testing.T) {
			runExampleCase(t, c)
		})
	}
}

func runExampleCase(t *testing.T, c exampleCase) {
	dir := filepath.Join("examples", c.dir)
	if !c.goProgram {
		t.Logf("examples/%s is a browser/JS example with its own npm test harness; not a go build target", c.dir)
		return
	}

	buildDir := "."
	buildTarget := "./" + filepath.ToSlash(dir) + "/..."
	if c.ownModule {
		buildDir = dir
		buildTarget = "./..."
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if c.needsNetwork {
		// Built but never run (see needsNetwork's doc comment): plain `go
		// build`, no -o needed since nothing downstream execs the result.
		build := exec.CommandContext(ctx, "go", "build", buildTarget)
		build.Dir = buildDir
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build %s (dir=%s): %v\n%s", buildTarget, buildDir, err, out)
		}
		if strings.TrimSpace(c.networkReason) == "" {
			t.Fatalf("examples/%s is marked needsNetwork with no stated reason", c.dir)
		}
		t.Logf("examples/%s built but not run: %s", c.dir, c.networkReason)
		return
	}

	// -o sends the built binary to the test's scratch directory instead of
	// the example's own directory, so this test never leaves a stray
	// executable behind in the working tree. buildTarget here names a
	// single main package, so a single -o path is valid.
	binPath := filepath.Join(t.TempDir(), "example")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	build := exec.CommandContext(ctx, "go", "build", "-o", binPath, buildTarget)
	build.Dir = buildDir
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build %s (dir=%s): %v\n%s", buildTarget, buildDir, err, out)
	}

	runCtx, runCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer runCancel()
	run := exec.CommandContext(runCtx, binPath)
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("running built example examples/%s exited non-zero: %v\n%s", c.dir, err, out)
	}
}
