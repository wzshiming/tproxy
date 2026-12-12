// Package elevated runs a program that captures with package tproxy from a process without administrator privileges, prompting the user for them:
// Run runs the program, its own executable, as Command with the privileges, and the child opens the capture and serves its flows.
// The sockets of package bypass need the privileges as well as tproxy.Open and tproxy.Clean, so there is no handle to pass back: the whole capture runs in the child.
//
// A program that uses it dispatches the child first thing in main:
//
//	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
//		os.Exit(elevated.Child(ctx, os.Args[2:], run))
//	}
//	if elevated.IsElevated() {
//		err = run(ctx, os.Args[1:], os.Stderr)
//	} else {
//		err = elevated.Run(ctx, os.Args[1:], os.Stderr)
//	}
package elevated

import (
	"context"
	"io"

	"github.com/wzshiming/tproxy/internal/elevated"
)

// Command is the subcommand Run runs the program as; the program must dispatch os.Args[1] == Command to Child with os.Args[2:].
const Command = elevated.Command

// ErrDenied reports that the user refused the administrator prompt of Run; errors.Is also matches it with elevate.ErrDenied.
var ErrDenied = elevated.ErrDenied

// ExitError is the error of Run for a child that exited with Code after it said why it failed: what it said was copied already, and the caller would exit with Code.
type ExitError = elevated.ExitError

// IsElevated reports whether the process has the administrator privileges that tproxy.Open and tproxy.Clean need: root on Unix, an elevated process on Windows.
func IsElevated() bool {
	return elevated.IsElevated()
}

// Run runs the program, its own executable, as Command with args, with administrator privileges that the user is prompted for, until ctx ends or the child exits.
// It is for a program that is not IsElevated; the child, which Child runs, opens the capture and serves its flows itself.
//
// The child connects back; what it writes to the out of Child, its logs and why it failed, is copied to out.
// Once ctx ends Run closes its side of the connection, which ends the ctx of the child, and waits for the child to remove its rules and exit;
// a child also stops when this process dies, as its side closes then too. Until the child connects, ctx ending ends the prompt.
//
// It returns nil once ctx ended or the child finished, ErrDenied when the user refused the prompt, an *ExitError when the child failed and said why, and any other error with the reason.
// args may hold no control characters: the launchers of some systems hand them to a shell.
func Run(ctx context.Context, args []string, out io.Writer) error {
	return elevated.Run(ctx, args, out)
}

// Child runs the child that Run launches, with args, the arguments past Command, and returns its exit code.
// It connects back to the parent and calls run with the args Run was given, out, a writer to the parent's out of Run in place of the standard error,
// and a ctx that ends with ctx or once the parent's ctx ended or the parent died; run opens the capture, serves it until its ctx ends, and returns once its rules are removed.
// The code is 0 when run returns nil, the Code of an *ExitError it returns, 1 for any other error, which it writes to out first, and 2 when it cannot connect back.
func Child(ctx context.Context, args []string, run func(ctx context.Context, args []string, out io.Writer) error) int {
	return elevated.Child(ctx, args, run)
}
