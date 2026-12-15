package elevated

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tproxy/internal/elevation"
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

// testChild has Run launch, in place of a process behind a prompt, a child in this process that runs child with the connection to its parent and its flags,
// and exits with what child returns; a child that fails to connect exits 2, as main does. It returns the launches.
func testChild(t *testing.T, child func(ctx context.Context, parent net.Conn, flags []string) error) <-chan testLaunch {
	t.Helper()
	prevLaunch := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prevLaunch })
	launches := make(chan testLaunch, 4)
	elevation.Launch = func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		launches <- testLaunch{ctx, exe, args}
		proc := &testProc{done: make(chan struct{})}
		go func() {
			defer close(proc.done)
			if len(args) == 0 || args[0] != Command {
				proc.err = &elevate.ExitError{Code: 2, Stderr: "not launched as " + Command}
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

// testRunElevated runs Run with args and returns its ctx's cancel, what it copies from the child, and its result once it returns.
func testRunElevated(t *testing.T, args ...string) (cancel context.CancelFunc, out *syncBuffer, result <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	out = &syncBuffer{}
	done := make(chan error, 1)
	prev := elevation.IsElevated
	t.Cleanup(func() { elevation.IsElevated = prev })
	elevation.IsElevated = func() bool { return false }
	local := func(context.Context, []string, io.Writer) error {
		t.Error("Run ran its function in a process without administrator privileges")
		return nil
	}
	go func() { done <- Run(ctx, nil, args, out, local) }()
	return cancel, out, done
}

func testResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return within 10s")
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

func TestRunElevatedLaunchesItselfWithTheFlagsAndCopiesWhatTheChildSaysUntilCtxEnds(t *testing.T) {
	gotFlags := make(chan []string, 1)
	launches := testChild(t, func(ctx context.Context, parent net.Conn, flags []string) error {
		gotFlags <- flags
		return untilParentCloses(ctx, parent, flags)
	})
	flags := []string{"-udp", "-bypass", "", "-dns=192.0.2.1:53"}
	cancel, out, result := testRunElevated(t, flags...)
	testWaitFor(t, out, "the traffic is captured\n")
	select {
	case err := <-result:
		t.Fatalf("Run returned %v while its child runs and its ctx lasts", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	if err := testResult(t, result); err != nil {
		t.Errorf("Run = %v once its ctx ended and its child stopped, want nil", err)
	}
	if got, want := out.String(), "the traffic is captured\nthe rules have been removed\n"; got != want {
		t.Errorf("Run copied %q from its child, want %q: what it says after it was told to stop too", got, want)
	}
	l := <-launches
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	if l.exe != self || len(l.args) < 2 || l.args[0] != Command {
		t.Errorf("launched %q %q, want this executable %q as %s", l.exe, l.args, self, Command)
	}
	if got := <-gotFlags; !slices.Equal(got, flags) {
		t.Errorf("the child was given the flags %q, want %q", got, flags)
	}
}

func TestRunElevatedLetsTheChildOutliveCtxToRemoveItsRules(t *testing.T) {
	stopped := make(chan error, 1)
	testChild(t, func(ctx context.Context, parent net.Conn, _ []string) error {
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
		t.Errorf("Run = %v, want nil", err)
	}
	if err := <-stopped; err != nil {
		t.Errorf("the launch's ctx ended with %v while the child was stopping, want it to outlive Run's ctx until the child exits", err)
	}
}

func TestRunElevatedReturnsOnceAChildThatFinishedExits(t *testing.T) {
	testChild(t, func(_ context.Context, parent net.Conn, _ []string) error {
		fmt.Fprintln(parent, "the rules have been removed")
		return nil
	})
	_, out, result := testRunElevated(t, "-clean")
	if err := testResult(t, result); err != nil {
		t.Errorf("Run = %v for a child that exited 0, want nil", err)
	}
	if got, want := out.String(), "the rules have been removed\n"; got != want {
		t.Errorf("Run copied %q, want %q", got, want)
	}
}

func TestRunElevatedExitsWithTheCodeOfAChildThatSaidWhyItFailed(t *testing.T) {
	testChild(t, func(_ context.Context, parent net.Conn, _ []string) error {
		fmt.Fprintln(parent, "tproxy: no such backend")
		return &elevate.ExitError{Code: 1}
	})
	_, out, result := testRunElevated(t)
	err := testResult(t, result)
	if exit, ok := errors.AsType[*ExitError](err); !ok || exit.Code != 1 {
		t.Errorf("Run = %v for a child that exited 1 after connecting, want *ExitError 1: the child said why", err)
	}
	if got, want := out.String(), "tproxy: no such backend\n"; got != want {
		t.Errorf("Run copied %q, want %q", got, want)
	}
}

func TestRunElevatedSaysThePromptWasRefused(t *testing.T) {
	prev := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prev })
	elevation.Launch = func(context.Context, string, []string) (elevate.Proc, error) {
		proc := &testProc{done: make(chan struct{}), err: elevate.ErrDenied}
		close(proc.done)
		return proc, nil
	}
	_, _, result := testRunElevated(t)
	if err := testResult(t, result); err != elevate.ErrDenied {
		t.Errorf("Run = %v after the prompt was refused, want elevate.ErrDenied", err)
	}
}

func TestRunElevatedReportsAChildThatExitsWithoutConnecting(t *testing.T) {
	prev := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prev })
	for _, tc := range []struct {
		exit error
		want string
	}{
		{&elevate.ExitError{Code: 7, Stderr: "boom"}, "boom"},
		{nil, "exited before connecting back"},
	} {
		elevation.Launch = func(context.Context, string, []string) (elevate.Proc, error) {
			proc := &testProc{done: make(chan struct{}), err: tc.exit}
			close(proc.done)
			return proc, nil
		}
		_, _, result := testRunElevated(t)
		err := testResult(t, result)
		if _, silent := errors.AsType[*ExitError](err); err == nil || silent || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Run = %v for a child that exited with %v before connecting, want an error holding %q", err, tc.exit, tc.want)
		}
	}
}

func TestRunElevatedReportsThatAskingForPrivilegesFailed(t *testing.T) {
	prev := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prev })
	noLauncher := errors.New("no launcher")
	elevation.Launch = func(context.Context, string, []string) (elevate.Proc, error) { return nil, noLauncher }
	_, _, result := testRunElevated(t)
	if err := testResult(t, result); !errors.Is(err, noLauncher) || !strings.Contains(err.Error(), "needs administrator privileges") {
		t.Errorf("Run = %v, want the launch error and that the rules need administrator privileges", err)
	}
}

func TestRunElevatedEndsThePromptWhenCtxEndsBeforeTheChildConnects(t *testing.T) {
	prev := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prev })
	launched := make(chan context.Context, 1)
	elevation.Launch = func(ctx context.Context, _ string, _ []string) (elevate.Proc, error) {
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
		t.Fatal("the launch's ctx is ended while Run's lasts")
	}
	cancel()
	if err := testResult(t, result); err != nil {
		t.Errorf("Run = %v once its ctx ended at the prompt, want nil as when it ends later", err)
	}
	if lctx.Err() == nil {
		t.Error("the launch's ctx still lasts after Run returned, want the prompt ended with it")
	}
}

func TestRunElevatedRefusesAControlCharacterInAnArgument(t *testing.T) {
	launches := testChild(t, untilParentCloses)
	_, _, result := testRunElevated(t, "-listen=127.0.0.1:1\n-clean")
	if err := testResult(t, result); err == nil || !strings.Contains(err.Error(), "control character") {
		t.Errorf("Run = %v for an argument holding a newline, want it refused", err)
	}
	if len(launches) != 0 {
		t.Error("Run launched a child for an argument it refuses")
	}
}

func TestRunElevatedGivesUpOnAChildThatDoesNotStop(t *testing.T) {
	prev := childExitTimeout
	t.Cleanup(func() { childExitTimeout = prev })
	childExitTimeout = 100 * time.Millisecond
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	testChild(t, func(_ context.Context, parent net.Conn, _ []string) error {
		fmt.Fprintln(parent, "up")
		<-hang
		return nil
	})
	cancel, out, result := testRunElevated(t)
	testWaitFor(t, out, "up\n")
	cancel()
	if err := testResult(t, result); err == nil || !strings.Contains(err.Error(), "Clean") {
		t.Errorf("Run = %v for a child that did not stop, want an error that names Clean for the rules it may leave", err)
	}
}

// TestDialParentRefusesArgumentsThatAreNotWhereAParentListens checks that the child names its own usage for arguments connect.Dial refuses, which elevate's tests cover over both networks.
func TestDialParentRefusesArgumentsThatAreNotWhereAParentListens(t *testing.T) {
	for _, args := range [][]string{nil, {"relative/s"}, {"-clean"}, {"192.0.2.1:1", "token"}} {
		if conn, _, err := dialParent(args); err == nil || !strings.Contains(err.Error(), "usage: "+Command) {
			if conn != nil {
				conn.Close()
			}
			t.Errorf("dialParent(%q) = %v, want the usage of %s", args, err, Command)
		}
	}
}

func TestRunElevatedWaitsForAChildThatOutlivesItsLauncherToStop(t *testing.T) {
	prev := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prev })
	elevation.Launch = func(_ context.Context, _ string, args []string) (elevate.Proc, error) {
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
		t.Errorf("Run = %v once its ctx ended, want nil whatever the launcher exited with", err)
	}
	if got, want := out.String(), "up\nthe rules have been removed\n"; got != want {
		t.Errorf("Run copied %q, want %q: it returned before its child closed the connection", got, want)
	}
}

// syncBuffer is a bytes.Buffer safe to read while another goroutine writes it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testChildRun has Run launch, in place of a process behind a prompt, Child in this process with run, exiting with the code Child returns.
func testChildRun(t *testing.T, run func(ctx context.Context, args []string, out io.Writer) error) {
	t.Helper()
	prev := elevation.Launch
	t.Cleanup(func() { elevation.Launch = prev })
	elevation.Launch = func(ctx context.Context, _ string, args []string) (elevate.Proc, error) {
		proc := &testProc{done: make(chan struct{})}
		go func() {
			defer close(proc.done)
			if len(args) == 0 || args[0] != Command {
				proc.err = &elevate.ExitError{Code: 2}
				return
			}
			if code := Helper(context.WithoutCancel(ctx), args[1:], run); code != 0 {
				proc.err = &elevate.ExitError{Code: code}
			}
		}()
		return proc, nil
	}
}

func TestHelperRunsWithTheArgumentsUntilTheParentStops(t *testing.T) {
	gotArgs := make(chan []string, 1)
	testChildRun(t, func(ctx context.Context, args []string, out io.Writer) error {
		gotArgs <- args
		fmt.Fprintln(out, "the traffic is captured")
		<-ctx.Done()
		fmt.Fprintln(out, "the rules have been removed")
		return nil
	})
	args := []string{"-udp", "", "x"}
	cancel, out, result := testRunElevated(t, args...)
	testWaitFor(t, out, "the traffic is captured\n")
	cancel()
	if err := testResult(t, result); err != nil {
		t.Errorf("Run = %v once its ctx ended, want nil", err)
	}
	if got, want := out.String(), "the traffic is captured\nthe rules have been removed\n"; got != want {
		t.Errorf("Run copied %q, want %q", got, want)
	}
	if got := <-gotArgs; !slices.Equal(got, args) {
		t.Errorf("run was given %q, want %q", got, args)
	}
}

func TestHelperSaysWhyRunFailedAndExits1(t *testing.T) {
	testChildRun(t, func(context.Context, []string, io.Writer) error {
		return errors.New("tproxy: no such backend")
	})
	_, out, result := testRunElevated(t)
	err := testResult(t, result)
	if exit, ok := errors.AsType[*ExitError](err); !ok || exit.Code != 1 {
		t.Errorf("Run = %v for a run that failed, want *ExitError 1", err)
	}
	if got, want := out.String(), "tproxy: no such backend\n"; got != want {
		t.Errorf("Run copied %q, want %q", got, want)
	}
}

func TestHelperExitsWithTheCodeOfAnExitErrorWithoutSayingIt(t *testing.T) {
	testChildRun(t, func(_ context.Context, _ []string, out io.Writer) error {
		fmt.Fprintln(out, "usage")
		return &ExitError{Code: 2}
	})
	_, out, result := testRunElevated(t)
	err := testResult(t, result)
	if exit, ok := errors.AsType[*ExitError](err); !ok || exit.Code != 2 {
		t.Errorf("Run = %v for a run that returned *ExitError 2, want *ExitError 2", err)
	}
	if got, want := out.String(), "usage\n"; got != want {
		t.Errorf("Run copied %q, want %q", got, want)
	}
}

func TestHelperExits2WhenItCannotConnectBack(t *testing.T) {
	ran := false
	if code := Helper(t.Context(), []string{"-clean"}, func(context.Context, []string, io.Writer) error { ran = true; return nil }); code != 2 || ran {
		t.Errorf("Helper with no parent to connect to = %d, ran %v; want 2 without running", code, ran)
	}
}
