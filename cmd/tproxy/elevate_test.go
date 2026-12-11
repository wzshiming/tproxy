package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
)

// testProc is a launched child that exits with err once done closes.
type testProc struct {
	done chan struct{}
	err  error
}

func (p *testProc) Wait() error {
	<-p.done
	return p.err
}

// testLaunch is one call of launch.
type testLaunch struct {
	ctx  context.Context
	exe  string
	args []string
}

// testChild has runElevated launch, in place of a process behind a prompt, a child in this process that runs child with the connection to its parent and its flags,
// and exits with what child returns; a child that fails to connect exits 2, as main does. It returns the launches.
// The child connects over network, "unix" or "tcp".
func testChild(t *testing.T, network string, child func(ctx context.Context, parent net.Conn, flags []string) error) <-chan testLaunch {
	t.Helper()
	prevLaunch, prevNetwork := launch, childNetwork
	t.Cleanup(func() { launch, childNetwork = prevLaunch, prevNetwork })
	childNetwork = network
	launches := make(chan testLaunch, 4)
	launch = func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		launches <- testLaunch{ctx, exe, args}
		proc := &testProc{done: make(chan struct{})}
		go func() {
			defer close(proc.done)
			if len(args) == 0 || args[0] != elevatedCommand {
				proc.err = &elevate.ExitError{Code: 2, Stderr: "not launched as " + elevatedCommand}
				return
			}
			parent, flags, err := dialParent(args[1:])
			if err != nil {
				proc.err = &elevate.ExitError{Code: 2, Stderr: err.Error()}
				return
			}
			defer parent.Close()
			proc.err = child(ctx, parent, flags)
		}()
		return proc, nil
	}
	return launches
}

// testRunElevated runs runElevated with args and returns its ctx's cancel, what it copies from the child, and its result once it returns.
func testRunElevated(t *testing.T, args ...string) (cancel context.CancelFunc, out *syncBuffer, result <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	out = &syncBuffer{}
	done := make(chan error, 1)
	go func() { done <- runElevated(ctx, args, out) }()
	return cancel, out, done
}

func testResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("runElevated did not return within 10s")
		return nil
	}
}

func testWaitFor(t *testing.T, out *syncBuffer, want string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(out.String(), want); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the child's output is %q after 10s, want it to hold %q", out.String(), want)
		}
	}
}

// untilParentCloses is a child that says it is up, runs until its parent closes its side, as main's does, and says it stopped.
func untilParentCloses(_ context.Context, parent net.Conn, _ []string) error {
	fmt.Fprintln(parent, "the traffic is captured")
	io.Copy(io.Discard, parent)
	fmt.Fprintln(parent, "the rules have been removed")
	return nil
}

// testNetworks are the networks a child connects back over that the tests cover: both where a Unix socket is the platform's, and the loopback port alone elsewhere.
var testNetworks = func() []string {
	if childNetwork == "unix" {
		return []string{"unix", "tcp"}
	}
	return []string{childNetwork}
}()

// testNetwork is the network of the platform, for the tests that do not depend on it.
var testNetwork = childNetwork

func TestRunElevatedLaunchesItselfWithTheFlagsAndCopiesWhatTheChildSaysUntilCtxEnds(t *testing.T) {
	for _, network := range testNetworks {
		t.Run(network, func(t *testing.T) {
			gotFlags := make(chan []string, 1)
			launches := testChild(t, network, func(ctx context.Context, parent net.Conn, flags []string) error {
				gotFlags <- flags
				return untilParentCloses(ctx, parent, flags)
			})
			flags := []string{"-udp", "-bypass", "", "-dns=192.0.2.1:53"}
			cancel, out, result := testRunElevated(t, flags...)
			testWaitFor(t, out, "the traffic is captured\n")
			select {
			case err := <-result:
				t.Fatalf("runElevated returned %v while its child runs and its ctx lasts", err)
			case <-time.After(50 * time.Millisecond):
			}
			cancel()
			if err := testResult(t, result); err != nil {
				t.Errorf("runElevated = %v once its ctx ended and its child stopped, want nil", err)
			}
			if got, want := out.String(), "the traffic is captured\nthe rules have been removed\n"; got != want {
				t.Errorf("runElevated copied %q from its child, want %q: what it says after it was told to stop too", got, want)
			}
			l := <-launches
			self, _ := os.Executable()
			self, _ = filepath.EvalSymlinks(self)
			if l.exe != self || len(l.args) < 2 || l.args[0] != elevatedCommand {
				t.Errorf("launched %q %q, want this executable %q as %s", l.exe, l.args, self, elevatedCommand)
			}
			if got := <-gotFlags; !slices.Equal(got, flags) {
				t.Errorf("the child was given the flags %q, want %q", got, flags)
			}
		})
	}
}

func TestRunElevatedLetsTheChildOutliveCtxToRemoveItsRules(t *testing.T) {
	stopped := make(chan error, 1)
	testChild(t, testNetwork, func(ctx context.Context, parent net.Conn, _ []string) error {
		fmt.Fprintln(parent, "up")
		io.Copy(io.Discard, parent)
		// The launch's ctx must still be live while the child removes its rules: a launcher kills its child once it ends.
		time.Sleep(50 * time.Millisecond)
		stopped <- ctx.Err()
		return nil
	})
	cancel, out, result := testRunElevated(t)
	testWaitFor(t, out, "up\n")
	cancel()
	if err := testResult(t, result); err != nil {
		t.Errorf("runElevated = %v, want nil", err)
	}
	if err := <-stopped; err != nil {
		t.Errorf("the launch's ctx ended with %v while the child was stopping, want it to outlive runElevated's ctx until the child exits", err)
	}
}

func TestRunElevatedReturnsOnceAChildThatFinishedExits(t *testing.T) {
	testChild(t, testNetwork, func(_ context.Context, parent net.Conn, _ []string) error {
		fmt.Fprintln(parent, "the rules have been removed")
		return nil
	})
	_, out, result := testRunElevated(t, "-clean")
	if err := testResult(t, result); err != nil {
		t.Errorf("runElevated = %v for a child that exited 0, want nil", err)
	}
	if got, want := out.String(), "the rules have been removed\n"; got != want {
		t.Errorf("runElevated copied %q, want %q", got, want)
	}
}

func TestRunElevatedExitsWithTheCodeOfAChildThatSaidWhyItFailed(t *testing.T) {
	testChild(t, testNetwork, func(_ context.Context, parent net.Conn, _ []string) error {
		fmt.Fprintln(parent, "tproxy: no such backend")
		return &elevate.ExitError{Code: 1}
	})
	_, out, result := testRunElevated(t)
	err := testResult(t, result)
	if exit, ok := errors.AsType[exitError](err); !ok || int(exit) != 1 {
		t.Errorf("runElevated = %v for a child that exited 1 after connecting, want exitError(1): the child said why", err)
	}
	if got, want := out.String(), "tproxy: no such backend\n"; got != want {
		t.Errorf("runElevated copied %q, want %q", got, want)
	}
}

func TestRunElevatedSaysThePromptWasRefused(t *testing.T) {
	prev := launch
	t.Cleanup(func() { launch = prev })
	launch = func(context.Context, string, []string) (elevate.Proc, error) {
		proc := &testProc{done: make(chan struct{}), err: elevate.ErrDenied}
		close(proc.done)
		return proc, nil
	}
	_, _, result := testRunElevated(t)
	if err := testResult(t, result); err != errDenied || !strings.Contains(err.Error(), "the privilege prompt was refused") {
		t.Errorf("runElevated = %v after the prompt was refused, want errDenied", err)
	}
}

func TestRunElevatedReportsAChildThatExitsWithoutConnecting(t *testing.T) {
	prev := launch
	t.Cleanup(func() { launch = prev })
	for _, tc := range []struct {
		exit error
		want string
	}{
		{&elevate.ExitError{Code: 7, Stderr: "boom"}, "boom"},
		{nil, "exited before connecting back"},
	} {
		launch = func(context.Context, string, []string) (elevate.Proc, error) {
			proc := &testProc{done: make(chan struct{}), err: tc.exit}
			close(proc.done)
			return proc, nil
		}
		_, _, result := testRunElevated(t)
		err := testResult(t, result)
		if _, silent := errors.AsType[exitError](err); err == nil || silent || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("runElevated = %v for a child that exited with %v before connecting, want an error holding %q", err, tc.exit, tc.want)
		}
	}
}

func TestRunElevatedReportsThatAskingForPrivilegesFailed(t *testing.T) {
	prev := launch
	t.Cleanup(func() { launch = prev })
	noLauncher := errors.New("no launcher")
	launch = func(context.Context, string, []string) (elevate.Proc, error) { return nil, noLauncher }
	_, _, result := testRunElevated(t)
	if err := testResult(t, result); !errors.Is(err, noLauncher) || !strings.Contains(err.Error(), "needs administrator privileges") {
		t.Errorf("runElevated = %v, want the launch error and that the rules need administrator privileges", err)
	}
}

func TestRunElevatedEndsThePromptWhenCtxEndsBeforeTheChildConnects(t *testing.T) {
	prev := launch
	t.Cleanup(func() { launch = prev })
	launched := make(chan context.Context, 1)
	launch = func(ctx context.Context, _ string, _ []string) (elevate.Proc, error) {
		proc := &testProc{done: make(chan struct{})}
		// The prompt stays up until its launch is cancelled.
		go func() {
			<-ctx.Done()
			proc.err = ctx.Err()
			close(proc.done)
		}()
		launched <- ctx
		return proc, nil
	}
	cancel, _, result := testRunElevated(t)
	lctx := <-launched
	if lctx.Err() != nil {
		t.Fatal("the launch's ctx is ended while runElevated's lasts")
	}
	cancel()
	if err := testResult(t, result); err != nil {
		t.Errorf("runElevated = %v once its ctx ended at the prompt, want nil as when it ends later", err)
	}
	if lctx.Err() == nil {
		t.Error("the launch's ctx still lasts after runElevated returned, want the prompt ended with it")
	}
}

func TestRunElevatedTakesOnlyTheConnectionThatPresentsTheToken(t *testing.T) {
	release := make(chan struct{})
	launches := testChild(t, "tcp", func(ctx context.Context, parent net.Conn, flags []string) error {
		<-release
		return untilParentCloses(ctx, parent, flags)
	})
	cancel, out, result := testRunElevated(t)
	l := <-launches
	// Another process of the machine reaches the port, but does not know the token.
	intruder, err := net.Dial("tcp", l.args[1])
	if err != nil {
		t.Fatalf("dial the parent at %q: %v", l.args[1], err)
	}
	defer intruder.Close()
	fmt.Fprintf(intruder, "%s\nthe intruder speaks\n", strings.Repeat("0", len(l.args[2])))
	intruder.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := bufio.NewReader(intruder).ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a connection with a wrong token read %v, want it closed by the parent", err)
	}
	close(release)
	testWaitFor(t, out, "the traffic is captured\n")
	cancel()
	if err := testResult(t, result); err != nil {
		t.Errorf("runElevated = %v, want nil", err)
	}
	if got := out.String(); strings.Contains(got, "intruder") {
		t.Errorf("runElevated copied %q, want nothing of a connection without the token", got)
	}
}

func TestRunElevatedRefusesAControlCharacterInAnArgument(t *testing.T) {
	launches := testChild(t, testNetwork, untilParentCloses)
	_, _, result := testRunElevated(t, "-listen=127.0.0.1:1\n-clean")
	if err := testResult(t, result); err == nil || !strings.Contains(err.Error(), "control character") {
		t.Errorf("runElevated = %v for an argument holding a newline, want it refused", err)
	}
	if len(launches) != 0 {
		t.Error("runElevated launched a child for an argument it refuses")
	}
}

func TestRunElevatedGivesUpOnAChildThatDoesNotStop(t *testing.T) {
	prev := childExitTimeout
	t.Cleanup(func() { childExitTimeout = prev })
	childExitTimeout = 100 * time.Millisecond
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	testChild(t, testNetwork, func(_ context.Context, parent net.Conn, _ []string) error {
		fmt.Fprintln(parent, "up")
		<-hang
		return nil
	})
	cancel, out, result := testRunElevated(t)
	testWaitFor(t, out, "up\n")
	cancel()
	if err := testResult(t, result); err == nil || !strings.Contains(err.Error(), "-clean") {
		t.Errorf("runElevated = %v for a child that did not stop, want an error that names -clean for the rules it may leave", err)
	}
}

func TestDialParentRefusesArgumentsThatAreNotWhereAParentListens(t *testing.T) {
	prev := childNetwork
	t.Cleanup(func() { childNetwork = prev })
	for _, tc := range []struct {
		network string
		args    []string
	}{
		{"unix", nil},
		{"unix", []string{"relative/s"}},
		{"unix", []string{"-clean"}},
		{"tcp", nil},
		{"tcp", []string{"127.0.0.1:1"}},
		{"tcp", []string{"192.0.2.1:1", "token"}},
		{"tcp", []string{"localhost:1", "token"}},
	} {
		childNetwork = tc.network
		if conn, _, err := dialParent(tc.args); err == nil || !strings.Contains(err.Error(), "usage: "+elevatedCommand) {
			if conn != nil {
				conn.Close()
			}
			t.Errorf("dialParent(%q) over %s = %v, want the usage of %s", tc.args, tc.network, err, elevatedCommand)
		}
	}
}

// TestMainAsTheChildReportsToItsParentAndExitsWithItsCode runs main for real as the child runElevated launches, in a process of the test binary:
// what main refuses, here a flag, reaches the parent over the connection, and its exit code is runElevated's.
func TestMainAsTheChildReportsToItsParentAndExitsWithItsCode(t *testing.T) {
	prev := launch
	t.Cleanup(func() { launch = prev })
	launch = func(ctx context.Context, _ string, args []string) (elevate.Proc, error) {
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), testRunMainEnv+"=1")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		proc := &testProc{done: make(chan struct{})}
		go func() {
			defer close(proc.done)
			if ee, ok := errors.AsType[*exec.ExitError](cmd.Wait()); ok {
				proc.err = &elevate.ExitError{Code: ee.ExitCode()}
			}
		}()
		return proc, nil
	}
	_, out, result := testRunElevated(t, "-ready-port=70000")
	err := testResult(t, result)
	if exit, ok := errors.AsType[exitError](err); !ok || int(exit) != 2 {
		t.Errorf("runElevated = %v for a child main refusing -ready-port=70000, want exitError(2)", err)
	}
	if want := `invalid value "70000" for flag -ready-port`; !strings.HasPrefix(out.String(), want) {
		t.Errorf("the parent was told %q, want it to begin with %q", out.String(), want)
	}

	// Past its flags, here at the flag that stops a test child, main as the child says to its parent what it would say on its standard error.
	_, out, result = testRunElevated(t, "-bypass=", testStopFlag)
	err = testResult(t, result)
	if exit, ok := errors.AsType[exitError](err); !ok || int(exit) != testStopExitCode {
		t.Errorf("runElevated = %v for a child main stopped after its flags, want exitError(%d)", err, testStopExitCode)
	}
	if want := "main parsed up to " + testStopFlag; !strings.Contains(out.String(), want) {
		t.Errorf("the parent was told %q, want %q", out.String(), want)
	}
}

func TestRunElevatedWaitsForAChildThatOutlivesItsLauncherToStop(t *testing.T) {
	prev := launch
	t.Cleanup(func() { launch = prev })
	launch = func(_ context.Context, _ string, args []string) (elevate.Proc, error) {
		proc := &testProc{done: make(chan struct{}), err: &elevate.ExitError{Code: 130}}
		go func() {
			parent, _, err := dialParent(args[1:])
			if err != nil {
				close(proc.done)
				return
			}
			defer parent.Close()
			fmt.Fprintln(parent, "up")
			io.Copy(io.Discard, parent)
			// The launcher dies of the signal that stops the parent, while the child still removes its rules.
			close(proc.done)
			time.Sleep(200 * time.Millisecond)
			fmt.Fprintln(parent, "the rules have been removed")
		}()
		return proc, nil
	}
	cancel, out, result := testRunElevated(t)
	testWaitFor(t, out, "up\n")
	cancel()
	if err := testResult(t, result); err != nil {
		t.Errorf("runElevated = %v once its ctx ended, want nil whatever the launcher exited with", err)
	}
	if got, want := out.String(), "up\nthe rules have been removed\n"; got != want {
		t.Errorf("runElevated copied %q, want %q: it returned before its child closed the connection", got, want)
	}
}
