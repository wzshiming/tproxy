// Package elevated runs what a program does with package tproxy from a process with or without administrator privileges, prompting the user for them when it has none:
// the program's own executable, run as Command with the privileges, opens the capture.
// Package tproxy alone never prompts, and does not link in github.com/wzshiming/elevate, which this package launches the helper with.
//
// There are two ways to split the work. With Run the whole capture runs in the helper, its handler included: the sockets of package bypass need the privileges as well as tproxy.Open and tproxy.Clean, so there is nothing to hand back, as package tun/elevated does a TUN.
// With Serve, or Start, the helper hands each flow back to the process over loopback, so that a handler with the state of the process serves it, and opens the sockets of the process out of the capture for it, see Escape;
// the Capture of Start changes the rules of the capture in the helper with Update. Clean removes the rules a capture left behind, as tproxy.Clean does, with the privileges.
//
// A program that uses Run dispatches the helper first thing in main:
//
//	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
//		os.Exit(elevated.Helper(ctx, os.Args[2:], run))
//	}
//	err := elevated.Run(ctx, os.Args[1:], os.Stderr, run)
//
// and one that uses Serve dispatches it to RunRelay:
//
//	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
//		os.Exit(elevated.Helper(ctx, os.Args[2:], elevated.RunRelay))
//	}
//	escape := &elevated.Escape{}
//	err := elevated.Serve(ctx, tproxy.DefaultConfig(), handlerThatDialsWith(escape), elevated.Options{Escape: escape})
//
// Either way Helper serves Clean as well.
package elevated

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/internal/elevation"
)

// cleanCommand is the first argument of Run for the helper of Clean, which Helper serves itself; -backend= and the backend follow.
const cleanCommand = "tproxy-clean"

// cleanBackend is tproxy.Clean, a test puts a fake in its place.
var cleanBackend = tproxy.Clean

// Clean is tproxy.Clean from a process with or without administrator privileges: it removes the rules left over by a run of backend that did not shut down cleanly, empty being tproxy.DefaultBackend,
// in this process when it has the privileges, and otherwise in the helper, the program's own executable run as Command with them, which the user is prompted for: the program has to dispatch Command to Helper, see the package documentation.
// It returns ErrDenied when the user declines the prompt, ctx.Err() once ctx ends before the helper is done, and otherwise the error of tproxy.Clean.
// It is CleanWith with the prompt.
func Clean(ctx context.Context, backend string) error {
	return CleanWith(ctx, nil, backend)
}

// CleanWith is Clean with the helper started by launcher, as for RunWith.
func CleanWith(ctx context.Context, launcher elevate.Launcher, backend string) error {
	if elevation.IsElevated() {
		return cleanBackend(backend)
	}
	out := &lineBuffer{}
	err := RunWith(ctx, launcher, []string{cleanCommand, "-backend=" + backend}, out, clean)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if _, ok := errors.AsType[*ExitError](err); ok {
		if said := out.String(); said != "" {
			// The helper said why already.
			return errors.New(said)
		}
	}
	return err
}

// clean is the RunFunc of the helper of Clean, which Helper runs in place of its own for the arguments of Clean.
func clean(_ context.Context, args []string, _ io.Writer) error {
	if len(args) == 2 && args[0] == cleanCommand {
		if backend, ok := strings.CutPrefix(args[1], "-backend="); ok {
			return cleanBackend(backend)
		}
	}
	return fmt.Errorf("tproxy: the arguments of clean %q, want those of Clean", args)
}

// lineBuffer keeps what is written to it, safe to read while it is written.
type lineBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lineBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns what was written, less the spaces around it.
func (b *lineBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}
