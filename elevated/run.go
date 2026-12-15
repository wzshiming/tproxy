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

	"github.com/wzshiming/tproxy/internal/elevation"
)

var (
	// childConnectTimeout is how long the child may take to connect back, the prompt it starts behind included.
	childConnectTimeout = helper.DefaultConnectTimeout
	// childExitTimeout is how long the child may take to remove its rules and exit once told to stop.
	childExitTimeout = 30 * time.Second
)

// Command is the subcommand Run runs the helper as; the program must dispatch os.Args[1] == Command to Helper with os.Args[2:].
// The Args of the connect.Listener the helper is to connect to follow it, and then the arguments of Run.
const Command = "tproxy-elevated"

// ErrDenied reports that the user declined the administrator prompt; it is elevate.ErrDenied.
var ErrDenied = elevate.ErrDenied

// ExitError is the error of Run for a helper that exited with Code after it said why it failed: what it said was copied already, and the caller would exit with Code; it is elevate.ExitError.
type ExitError = elevate.ExitError

// RunFunc does what needs administrator privileges: it opens the capture with tproxy.Open, serves it until ctx ends and returns once its rules are removed,
// writing what it logs and why it fails to out. args are those given to Run.
type RunFunc func(ctx context.Context, args []string, out io.Writer) error

// Run runs run with args and out in this process when it has administrator privileges, and otherwise in a helper, the program's own executable run as Command with args with them, which the user is prompted for.
//
// The helper connects back; what run writes to out there is copied to out here. Once ctx ends Run closes its side of the connection, which ends the ctx of run in the helper,
// and waits for the helper to remove its rules and exit; a helper also stops when this process dies, as its side closes then too. Until the helper connects, ctx ending ends the prompt.
//
// It returns what run returns in this process, and from a helper nil once ctx ended or run returned nil, ErrDenied when the user declined the prompt,
// an *ExitError when run failed and said why, and any other error with the reason. args may hold no control characters: the launchers of some systems hand them to a shell.
// The first of args may not be the word Clean launches the helper with.
//
// It is RunWith with the prompt.
func Run(ctx context.Context, args []string, out io.Writer, run RunFunc) error {
	return RunWith(ctx, nil, args, out, run)
}

// RunWith is Run with the helper started by launcher, as the Launch of helper.Launcher of
// github.com/wzshiming/elevate/helper does: a nil launcher is elevate.Launch, which prompts the user for administrator
// privileges, and elevate.Fallback(broker.Client{Path: socket}.Launch, elevate.Prompt()) asks a service that has them
// first.
func RunWith(ctx context.Context, launcher elevate.Launcher, args []string, out io.Writer, run RunFunc) error {
	if elevation.IsElevated() {
		return run(ctx, args, out)
	}
	launch := launcher
	if launch == nil {
		launch = elevation.Launch
	}
	l := helper.Launcher{Launch: launch, ConnectTimeout: childConnectTimeout}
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

// Helper runs the helper that Run and Clean launch as Command, with args, its arguments past Command, and returns its exit code.
// It connects back and calls run with the args Run was given, out, a writer to the out of Run in place of the standard error,
// and a ctx that ends with ctx or once the ctx of Run ended or its process died; for Clean it removes the rules of tproxy.Clean in place of calling run.
// The code is 0 when run returns nil, the Code of an *ExitError it returns, 1 for any other error, which it writes to out first, and 2 when it cannot connect back.
func Helper(ctx context.Context, args []string, run RunFunc) int {
	parent, rest, err := dialParent(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tproxy:", err)
		return 2
	}
	if len(rest) > 0 && rest[0] == cleanCommand {
		run = clean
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
