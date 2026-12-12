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
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/connect"
)

// Command is the first argument of the child Run launches; the Args of the connect.Listener it is to connect to follow it, and then the arguments of Run.
const Command = "tproxy-elevated"

// The process-level seams that tests replace.
var (
	// IsElevated reports whether the process already has administrator privileges.
	IsElevated = elevate.IsElevated
	// Launch starts a child behind the system's administrator prompt.
	Launch = func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		return elevate.Launch(ctx, exe, args)
	}
)

var (
	// childConnectTimeout is how long the child may take to connect back, the prompt it starts behind included.
	childConnectTimeout = 5 * time.Minute
	// childGrace is how long the connection of a child that exited already may take to be accepted.
	childGrace = 250 * time.Millisecond
	// childExitTimeout is how long the child may take to remove its rules and exit once told to stop.
	childExitTimeout = 30 * time.Second
)

// ErrDenied is the error of Run when the user refused the prompt; it is elevate.ErrDenied for errors.Is.
var ErrDenied error = deniedError{}

type deniedError struct{}

func (deniedError) Error() string {
	return "tproxy: the privilege prompt was refused; accept it or run as root/administrator"
}

func (deniedError) Is(target error) bool { return target == elevate.ErrDenied }

// ExitError is the error of Run for a child that connected back and exited with Code: it said why already, over the connection.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

// Run runs this executable as Command with args in a child with administrator privileges, which the user is prompted for: changing the rules of the system needs them,
// and so do the sockets that stay out of the redirection, so the whole command runs there rather than a helper of it.
// The child connects back and writes there what it logs and why it fails, which is copied to out. It stops as a root tproxy does on a signal,
// removing its rules, once ctx ends, which it learns by this side of the connection closing, as it also does when this process dies.
// It returns nil once ctx ended or the child finished, an *ExitError when the child failed and said why, ErrDenied when the user refused the prompt, and any other error with the reason.
func Run(ctx context.Context, args []string, out io.Writer) error {
	for _, arg := range args {
		// The launchers quote the arguments for a shell; one of these has no business in a flag.
		if strings.ContainsFunc(arg, func(r rune) bool { return r < 0x20 }) {
			return fmt.Errorf("tproxy: control character in argument %q", arg)
		}
	}
	ln, err := connect.Listen()
	if err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	defer ln.Close()
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}

	// Until the child connects, ctx ending ends the launch and with it the prompt; from then on the child outlives ctx, to remove its rules.
	lctx, lcancel := context.WithCancel(context.WithoutCancel(ctx))
	defer lcancel()
	stopCancel := context.AfterFunc(ctx, lcancel)
	defer stopCancel()
	proc, err := Launch(lctx, exe, slices.Concat([]string{Command}, ln.Args(), args))
	if err != nil {
		return fmt.Errorf("tproxy: changing the network rules needs administrator privileges, and asking for them failed: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- proc.Wait() }()

	found, done := make(chan net.Conn), make(chan struct{})
	defer close(done)
	go acceptChild(ln, found, done)
	connect := time.NewTimer(childConnectTimeout)
	defer connect.Stop()
	var conn net.Conn
	select {
	case conn = <-found:
	case err := <-exited:
		// A child quick to fail, or to finish, may have connected, said it and exited before its connection was taken.
		select {
		case conn = <-found:
			exited <- err
		case <-time.After(childGrace):
			if ctx.Err() != nil {
				return nil
			}
			return childFailure(err, false)
		}
	case <-ctx.Done():
		<-exited
		return nil
	case <-connect.C:
		lcancel()
		<-exited
		return fmt.Errorf("tproxy: the tproxy with administrator privileges did not connect back within %s", childConnectTimeout)
	}
	ln.Close()
	defer conn.Close()
	if !stopCancel() {
		// ctx ended as the child connected, and the launch with it.
		conn.Close()
		<-exited
		return nil
	}

	copied := make(chan struct{})
	go func() {
		io.Copy(out, conn)
		close(copied)
	}()
	var exitErr error
	select {
	case exitErr = <-exited:
	case <-ctx.Done():
		// The child stops once this side is closed, and says over the other what it does until it exits.
		if half, ok := conn.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		} else {
			conn.Close()
		}
		stopped := time.NewTimer(childExitTimeout)
		defer stopped.Stop()
		select {
		case exitErr = <-exited:
		case <-stopped.C:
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
	if exitErr == nil || ctx.Err() != nil {
		return nil
	}
	return childFailure(exitErr, true)
}

// childFailure explains err, how the child ended; said tells that the child connected, and so said itself why it failed.
func childFailure(err error, said bool) error {
	exit, exited := errors.AsType[*elevate.ExitError](err)
	switch {
	case errors.Is(err, elevate.ErrDenied):
		return ErrDenied
	case exited && said:
		return &ExitError{Code: exit.Code}
	case err == nil:
		return errors.New("tproxy: the tproxy with administrator privileges exited before connecting back")
	}
	return fmt.Errorf("tproxy: the tproxy with administrator privileges: %w", err)
}

// acceptChild sends to found each child that connects to ln until ln closes; once done closes, late ones are closed instead.
func acceptChild(ln *connect.Listener, found chan<- net.Conn, done <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case found <- conn:
		case <-done:
			conn.Close()
		}
	}
}

// Child runs the side of the child that Run launches: args are its arguments past Command. It connects back to the process that launched it,
// runs run with what Run was given, a writer to that process in place of the standard error, and a ctx that also ends once that process closes its side or dies,
// and returns the exit code: 0 when run returns nil, the Code of an *ExitError it returns, 1 for any other error, which it says to that process first, and 2 when it cannot connect back.
func Child(ctx context.Context, args []string, run func(ctx context.Context, args []string, out io.Writer) error) int {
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
