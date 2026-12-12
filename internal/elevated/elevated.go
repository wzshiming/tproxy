// Package elevated runs a program that captures with package tproxy in a child of its own with administrator privileges, which the user is prompted for,
// and connects the child back to it: the child says there what it logs and why it fails, and stops once the program closes its side.
package elevated

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/connect"
	"github.com/wzshiming/elevate/helper"
)

// Command is the first argument of the child Run launches; the Args of the connect.Listener it is to connect to follow it, and then the arguments of Run.
const Command = "tproxy-elevated"

// RunFunc runs what needs the privileges: it opens the capture, serves it until ctx ends and returns once the rules are removed, writing what it logs and why it fails to out.
type RunFunc func(ctx context.Context, args []string, out io.Writer) error

// ExitError is the error of Run for a child that exited with Code after it connected back, and so said why over the connection; it is elevate.ExitError.
type ExitError = elevate.ExitError

// The process-level seams that tests replace.
var (
	// IsElevated reports whether the process already has administrator privileges.
	IsElevated = elevate.IsElevated
	// Launch starts a child behind the system's administrator prompt; nil is elevate.Launch.
	Launch func(ctx context.Context, exe string, args []string) (elevate.Proc, error)
)

var (
	// childConnectTimeout is how long the child may take to connect back, the prompt it starts behind included.
	childConnectTimeout = helper.DefaultConnectTimeout
	// childExitTimeout is how long the child may take to remove its rules and exit once told to stop.
	childExitTimeout = 30 * time.Second
)

// Run runs run with args and out in this process when it has administrator privileges, and otherwise in a child, this executable run as Command with args with the privileges, which the user is prompted for:
// changing the rules of the system needs them, and so do the sockets that stay out of the redirection, so the whole capture runs there rather than a helper of it.
// The child connects back and writes there what run writes to out, which is copied to out. It stops once ctx ends, which it learns by this side of the connection closing, as it also does when this process dies.
// It returns nil once ctx ended or the child finished, elevate.ErrDenied when the user refused the prompt, an *ExitError when the child failed and said why, and any other error with the reason.
func Run(ctx context.Context, args []string, out io.Writer, run RunFunc) error {
	if IsElevated() {
		return run(ctx, args, out)
	}
	l := helper.Launcher{Launch: Launch, ConnectTimeout: childConnectTimeout}
	h, err := l.Start(ctx, Command, args)
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil
		}
		return startFailure(err)
	}
	conn := h.Conn()
	defer conn.Close()

	copied := make(chan struct{})
	go func() {
		io.Copy(out, conn)
		close(copied)
	}()
	select {
	case <-h.Done():
	case <-ctx.Done():
		// The child stops once this side is closed, and says over the other what it does until it exits.
		h.Stop(childExitTimeout)
		select {
		case <-h.Done():
		default:
			return fmt.Errorf("tproxy: the tproxy with administrator privileges did not stop within %s; tproxy.Clean, or cmd/tproxy -clean, removes the rules it may leave", childExitTimeout)
		}
	}
	// The launcher may exit before the child does, as one the signal that ended ctx reached too: the child is gone once it closed the connection, and what it said last is copied by then.
	closing := time.Second
	if ctx.Err() != nil {
		closing = childExitTimeout
	}
	select {
	case <-copied:
	case <-time.After(closing):
	}
	exitErr := h.Err()
	if exitErr == nil || ctx.Err() != nil {
		return nil
	}
	if exit, ok := errors.AsType[*ExitError](exitErr); ok {
		// The child said why already.
		return &ExitError{Code: exit.Code}
	}
	return fmt.Errorf("tproxy: the tproxy with administrator privileges: %w", exitErr)
}

// startFailure explains err, why the child did not connect back.
func startFailure(err error) error {
	switch {
	case errors.Is(err, elevate.ErrDenied):
		return elevate.ErrDenied
	case errors.Is(err, helper.ErrExited):
		return errors.New("tproxy: the tproxy with administrator privileges exited before connecting back")
	}
	if _, ok := errors.AsType[*ExitError](err); ok {
		// Not wrapped: an *ExitError of Run is one of a child that said why already.
		return fmt.Errorf("tproxy: the tproxy with administrator privileges exited before connecting back: %v", err)
	}
	return fmt.Errorf("tproxy: changing the network rules needs administrator privileges, and asking for them failed: %w", err)
}

// Helper runs the side of the child that Run launches: args are its arguments past Command. It connects back to the process that launched it,
// runs run with what Run was given, a writer to that process in place of the standard error, and a ctx that also ends once that process closes its side or dies,
// and returns the exit code: 0 when run returns nil, the Code of an *ExitError it returns, 1 for any other error, which it says to that process first, and 2 when it cannot connect back.
func Helper(ctx context.Context, args []string, run RunFunc) int {
	parent, rest, err := dialParent(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tproxy:", err)
		return 2
	}
	defer parent.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The parent tells its child to stop by closing its side, as it also does by dying.
	go func() {
		io.Copy(io.Discard, parent)
		cancel()
	}()
	err = run(ctx, rest, parent)
	if err == nil {
		return 0
	}
	if exit, ok := errors.AsType[*ExitError](err); ok {
		return exit.Code
	}
	fmt.Fprintln(parent, err)
	return 1
}

// dialParent connects the child to the process that launched it, at where the first of args say, the Args of its connect.Listener, and returns the rest of them, the flags.
func dialParent(args []string) (conn net.Conn, flags []string, err error) {
	conn, flags, err = connect.Dial(context.Background(), args)
	if errors.Is(err, connect.ErrUsage) {
		return nil, nil, errors.New("usage: " + Command + " <where the tproxy that runs it listens> [flags]")
	}
	return conn, flags, err
}
