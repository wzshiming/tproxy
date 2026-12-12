package tproxy

import (
	"context"
	"io"

	"github.com/wzshiming/tproxy/internal/elevated"
)

// ElevatedCommand is the subcommand RunElevated runs the program as; the program must dispatch os.Args[1] == ElevatedCommand to Elevated with os.Args[2:].
const ElevatedCommand = elevated.Command

// ErrDenied reports that the user refused the administrator prompt of RunElevated; errors.Is also matches it with elevate.ErrDenied.
var ErrDenied = elevated.ErrDenied

// ExitError is the error of RunElevated for a child that exited with Code after it said why it failed: what it said was copied already, and the caller would exit with Code.
type ExitError = elevated.ExitError

// IsElevated reports whether the process has the administrator privileges that Open and Clean need: root on Unix, an elevated process on Windows.
func IsElevated() bool {
	return elevated.IsElevated()
}

// RunElevated runs the program, its own executable, as ElevatedCommand with args, with administrator privileges that the user is prompted for, until ctx ends or the child exits.
// It is for a program that is not IsElevated: Open and Clean need the privileges, and so do the sockets of package bypass, so the child is to open the capture and serve its flows itself, not hand them back.
//
// The child connects back; what it writes to the out of Elevated, its logs and why it failed, is copied to out.
// Once ctx ends RunElevated closes its side of the connection, which ends the ctx of the child, and waits for the child to remove its rules and exit;
// a child also stops when this process dies, as its side closes then too. Until the child connects, ctx ending ends the prompt.
//
// It returns nil once ctx ended or the child finished, ErrDenied when the user refused the prompt, an *ExitError when the child failed and said why, and any other error with the reason.
// args may hold no control characters: the launchers of some systems hand them to a shell.
func RunElevated(ctx context.Context, args []string, out io.Writer) error {
	return elevated.Run(ctx, args, out)
}

// Elevated runs the child that RunElevated launches, with args, the arguments past ElevatedCommand, and returns its exit code; a program dispatches to it as
//
//	if len(os.Args) > 1 && os.Args[1] == tproxy.ElevatedCommand {
//		os.Exit(tproxy.Elevated(ctx, os.Args[2:], run))
//	}
//
// It connects back to the parent and calls run with the args RunElevated was given, out, a writer to the parent's out of RunElevated in place of the standard error,
// and a ctx that ends with ctx or once the parent's ctx ended or the parent died; run opens the capture, serves it until its ctx ends, and returns once its rules are removed.
// The code is 0 when run returns nil, the Code of an *ExitError it returns, 1 for any other error, which it writes to out first, and 2 when it cannot connect back.
func Elevated(ctx context.Context, args []string, run func(ctx context.Context, args []string, out io.Writer) error) int {
	return elevated.Child(ctx, args, run)
}
