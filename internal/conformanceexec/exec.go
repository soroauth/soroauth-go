// Package conformanceexec runs an external conformance implementation as a
// subprocess. It is internal so that no package a consumer imports spawns
// processes; conformance-run is its only caller.
package conformanceexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/soroauth/soroauth-go/conformance"
)

// maxOutput bounds what the harness reads from an implementation.
const maxOutput = 16 << 20

type cappedBuffer struct{ bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxOutput {
		return 0, errors.New("output is over the 16 MiB limit")
	}
	return b.Buffer.Write(p)
}

// Run runs the program argv as an implementation under test and grades
// its output. The returned error means the run itself could not happen (no
// program, unreadable vector); anything the implementation does wrong,
// including crashing or timing out, is a failure in the Report.
func Run(ctx context.Context, f *conformance.File, vectorsDir string, argv []string, stderr io.Writer) (conformance.Report, error) {
	if len(argv) == 0 {
		return conformance.Report{}, errors.New("conformanceexec: no implementation command given")
	}
	requests, err := conformance.Requests(f, vectorsDir)
	if err != nil {
		return conformance.Report{}, err
	}
	var stdin bytes.Buffer
	enc := json.NewEncoder(&stdin)
	enc.SetEscapeHTML(false)
	for _, r := range requests {
		if err := enc.Encode(r); err != nil {
			return conformance.Report{}, fmt.Errorf("conformanceexec: encoding case %q: %w", r.ID, err)
		}
	}

	var stdout cappedBuffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = &stdin
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	// Bound the wait when a grandchild keeps the pipes open after a kill.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return conformance.Report{}, fmt.Errorf("conformanceexec: starting %q: %w", argv[0], err)
	}
	var protocol []string
	if err := cmd.Wait(); err != nil {
		protocol = append(protocol, "implementation did not exit cleanly: "+err.Error())
	}
	if ctx.Err() != nil {
		protocol = append(protocol, "implementation did not finish in time")
	}
	return conformance.Grade(f, vectorsDir, stdout.String(), protocol), nil
}
