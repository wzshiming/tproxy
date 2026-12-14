// Package elevated runs what a program does with package tproxy from a process with or without administrator privileges, prompting the user for them when it has none:
// the program's own executable, run as Command with the privileges, opens the capture.
// Package tproxy alone never prompts, and does not link in github.com/wzshiming/elevate, which this package launches the helper with.
//
// There are two ways to split the work. With Run the whole capture runs in the helper, its handler included: the sockets of package bypass need the privileges as well as tproxy.Open and tproxy.Clean, so there is nothing to hand back, as package tun/elevated does a TUN.
// With Serve the helper hands each flow back to the process over loopback, so that a handler with the state of the process serves it, and opens the sockets of the process out of the capture for it, see Escape.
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
package elevated

import (
	"context"
	"io"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tproxy/internal/elevated"
)

// Command is the subcommand Run runs the helper as; the program must dispatch os.Args[1] == Command to Helper with os.Args[2:].
const Command = elevated.Command

// ErrDenied reports that the user declined the administrator prompt; it is elevate.ErrDenied.
var ErrDenied = elevate.ErrDenied

// ExitError is the error of Run for a helper that exited with Code after it said why it failed: what it said was copied already, and the caller would exit with Code; it is elevate.ExitError.
type ExitError = elevate.ExitError

// RunFunc does what needs administrator privileges: it opens the capture with tproxy.Open, serves it until ctx ends and returns once its rules are removed,
// writing what it logs and why it fails to out. args are those given to Run.
type RunFunc = elevated.RunFunc

// Run runs run with args and out in this process when it has administrator privileges, and otherwise in a helper, the program's own executable run as Command with args with them, which the user is prompted for.
//
// The helper connects back; what run writes to out there is copied to out here. Once ctx ends Run closes its side of the connection, which ends the ctx of run in the helper,
// and waits for the helper to remove its rules and exit; a helper also stops when this process dies, as its side closes then too. Until the helper connects, ctx ending ends the prompt.
//
// It returns what run returns in this process, and from a helper nil once ctx ended or run returned nil, ErrDenied when the user declined the prompt,
// an *ExitError when run failed and said why, and any other error with the reason. args may hold no control characters: the launchers of some systems hand them to a shell.
func Run(ctx context.Context, args []string, out io.Writer, run RunFunc) error {
	return elevated.Run(ctx, args, out, run)
}

// Helper runs the helper that Run launches as Command, with args, its arguments past Command, and returns its exit code.
// It connects back and calls run with the args Run was given, out, a writer to the out of Run in place of the standard error,
// and a ctx that ends with ctx or once the ctx of Run ended or its process died.
// The code is 0 when run returns nil, the Code of an *ExitError it returns, 1 for any other error, which it writes to out first, and 2 when it cannot connect back.
func Helper(ctx context.Context, args []string, run RunFunc) int {
	return elevated.Helper(ctx, args, run)
}
