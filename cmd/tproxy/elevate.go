package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/wzshiming/elevate"
)

// elevatedCommand is the first argument of the child runElevated launches; the arguments of dialParent follow it, and then the flags.
const elevatedCommand = "tproxy-elevated"

// The process-level seams that tests replace.
var (
	isElevated = elevate.IsElevated
	launch     = func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		return elevate.Launch(ctx, exe, args)
	}
)

var (
	// childConnectTimeout is how long the child may take to connect back, the prompt it starts behind included.
	childConnectTimeout = 5 * time.Minute
	// childTokenTimeout is how long a connection may take to present its token.
	childTokenTimeout = 10 * time.Second
	// childGrace is how long the connection of a child that exited already may take to be accepted.
	childGrace = 250 * time.Millisecond
	// childExitTimeout is how long the child may take to remove its rules and exit once told to stop.
	childExitTimeout = 30 * time.Second
)

// errDenied reports that the user refused the prompt.
var errDenied = errors.New("tproxy: the privilege prompt was refused; accept it or run as root/administrator")

// exitError is the exit code of a child that said itself why it failed.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// runElevated runs the command with args in a child with administrator privileges, which the user is prompted for: changing the rules of the system needs them,
// and so do the sockets that stay out of the redirection, so the whole command runs there rather than a helper of it.
// The child connects back and writes there what it logs and why it fails, which is copied to out. It stops as a root tproxy does on a signal,
// removing its rules, once ctx ends, which it learns by this side of the connection closing, as it also does when this process dies.
// It returns nil once ctx ended, an exitError when the child failed and said why, and any other error with the reason.
func runElevated(ctx context.Context, args []string, out io.Writer) error {
	for _, arg := range args {
		// The launchers quote the arguments for a shell; one of these has no business in a flag.
		if strings.ContainsFunc(arg, func(r rune) bool { return r < 0x20 }) {
			return fmt.Errorf("tproxy: control character in argument %q", arg)
		}
	}
	ln, where, token, cleanup, err := listenChild()
	if err != nil {
		return fmt.Errorf("tproxy: %w", err)
	}
	defer cleanup()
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
	proc, err := launch(lctx, exe, slices.Concat([]string{elevatedCommand}, where, args))
	if err != nil {
		return fmt.Errorf("tproxy: changing the network rules needs administrator privileges, and asking for them failed: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- proc.Wait() }()

	found, done := make(chan net.Conn), make(chan struct{})
	defer close(done)
	go acceptChild(ln, token, found, done)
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
			return fmt.Errorf("tproxy: the tproxy with administrator privileges did not stop within %s; run with -clean to remove the rules it may leave", childExitTimeout)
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
		return errDenied
	case exited && said:
		return exitError(exit.Code)
	case err == nil:
		return errors.New("tproxy: the tproxy with administrator privileges exited before connecting back")
	}
	return fmt.Errorf("tproxy: the tproxy with administrator privileges: %w", err)
}

// listenChild opens what the child connects back to, and returns where, the arguments that tell the child: a Unix socket that only this user and root reach,
// or with childNetwork "tcp", a loopback port and a token, which the child presents first to prove this process launched it.
func listenChild() (ln net.Listener, where []string, token string, cleanup func(), err error) {
	if childNetwork == "tcp" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, "", nil, err
		}
		token = hex.EncodeToString(b)
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, "", nil, err
		}
		return ln, []string{ln.Addr().String(), token}, token, func() { ln.Close() }, nil
	}
	dir, err := os.MkdirTemp("", "tproxy-")
	// The path of a Unix socket holds about a hundred bytes.
	if err == nil && len(dir+"/s") > 100 {
		os.Remove(dir)
		dir, err = os.MkdirTemp("/tmp", "tproxy-")
	}
	if err != nil {
		return nil, nil, "", nil, err
	}
	if err = os.Chmod(dir, 0o700); err == nil {
		ln, err = net.Listen("unix", dir+"/s")
	}
	if err != nil {
		os.RemoveAll(dir)
		return nil, nil, "", nil, err
	}
	return ln, []string{dir + "/s"}, "", func() {
		ln.Close()
		os.RemoveAll(dir)
	}, nil
}

// acceptChild sends to found each connection to ln, one that presents token within childTokenTimeout when there is a token, until ln closes; once done closes, late ones are closed instead.
func acceptChild(ln net.Listener, token string, found chan<- net.Conn, done <-chan struct{}) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			if token != "" {
				got := make([]byte, len(token))
				conn.SetReadDeadline(time.Now().Add(childTokenTimeout))
				if _, err := io.ReadFull(conn, got); err != nil || subtle.ConstantTimeCompare(got, []byte(token)) != 1 {
					conn.Close()
					return
				}
				conn.SetReadDeadline(time.Time{})
			}
			select {
			case found <- conn:
			case <-done:
				conn.Close()
			}
		}()
	}
}

// dialParent connects the child to the process that launched it, at where the first of args say, the arguments listenChild returned, and returns the rest of them, the flags.
func dialParent(args []string) (conn net.Conn, flags []string, err error) {
	usage := errors.New("usage: " + elevatedCommand + " <where the tproxy that runs it listens> [flags]")
	if childNetwork == "tcp" {
		if len(args) < 2 {
			return nil, nil, usage
		}
		addr, err := netip.ParseAddrPort(args[0])
		if err != nil || !addr.Addr().IsLoopback() {
			return nil, nil, usage
		}
		conn, err := net.DialTimeout("tcp", addr.String(), 5*time.Second)
		if err != nil {
			return nil, nil, err
		}
		if _, err := io.WriteString(conn, args[1]); err != nil {
			conn.Close()
			return nil, nil, err
		}
		return conn, args[2:], nil
	}
	if len(args) < 1 || !filepath.IsAbs(args[0]) {
		return nil, nil, usage
	}
	conn, err = net.DialTimeout("unix", args[0], 5*time.Second)
	if err != nil {
		return nil, nil, err
	}
	return conn, args[1:], nil
}
