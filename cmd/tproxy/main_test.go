package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/tproxy"
	"github.com/wzshiming/tproxy/elevated"
	ielevated "github.com/wzshiming/tproxy/internal/elevated"
)

// testRunMainEnv set to 1 makes the test binary run main instead of the tests.
const testRunMainEnv = "TPROXY_CMD_TEST_RUN_MAIN"

// testStopFlag ends every argument list testRunMain passes, so a child main that parses up to it exits there, never changing a rule of the machine.
const (
	testStopFlag     = "-tproxy-cmd-test-stop"
	testStopExitCode = 3
)

func TestMain(m *testing.M) {
	if os.Getenv(testRunMainEnv) == "1" {
		// A main that got past its flags must neither capture nor prompt for the privileges to.
		ielevated.IsElevated = func() bool { return false }
		ielevated.Launch = func(context.Context, string, []string) (elevate.Proc, error) {
			return nil, errors.New("a test child does not ask for privileges")
		}
		flag.BoolFunc(testStopFlag[1:], "exits the test child before main gets past flag parsing", func(string) error {
			fmt.Fprintf(stderr, "main parsed up to %s; every argument before it was accepted\n", testStopFlag)
			os.Exit(testStopExitCode)
			return nil
		})
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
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

// testRunMainTimeout bounds a child of testRunMain, which exits within flag parsing.
const testRunMainTimeout = 30 * time.Second

// testRunMain runs main in a child process of the test binary with args, each one flag in -name or -name=value form, then testStopFlag, and returns its exit code and stderr.
func testRunMain(t *testing.T, args ...string) (int, string) {
	t.Helper()
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") || arg == "-" || arg == "--" {
			t.Fatalf("run main %q: %q is not one flag, so parsing could stop before %s", args, arg, testStopFlag)
		}
	}
	return testRunMainUnchecked(t, args...)
}

// testRunMainUnchecked is testRunMain for args that may end the flags before testStopFlag: the caller sees to it that main exits without changing a rule of the machine.
func testRunMainUnchecked(t *testing.T, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testRunMainTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append(args, testStopFlag)...)
	cmd.Env = append(os.Environ(), testRunMainEnv+"=1")
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("run main %q: still running after %s, killed; stderr %q", args, testRunMainTimeout, stderr.String())
	}
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return ee.ExitCode(), stderr.String()
	}
	if err != nil {
		t.Fatalf("run main %q: %v", args, err)
	}
	return 0, stderr.String()
}

func TestMainRejectsAnInvalidDNSTargetLikeOtherFlags(t *testing.T) {
	wantCode, _ := testRunMain(t, "-ready-port=x")
	if wantCode == testStopExitCode {
		t.Fatalf("main -ready-port=x parsed up to %s, want -ready-port x rejected", testStopFlag)
	}
	for _, value := range []string{"1.1.1.1", "1.1.1.1:", ":53", "1.1.1.1:domain", "1.1.1.1:70000"} {
		code, stderr := testRunMain(t, "-dns="+value)
		if want := `invalid value "` + value + `" for flag -dns`; code != wantCode || !strings.Contains(stderr, want) {
			t.Errorf("main -dns %q exited %d with stderr %q, want exit %d, as for -ready-port x, with %q", value, code, stderr, wantCode, want)
		}
	}
}

func TestMainRejectsAnArgumentThatIsNoFlag(t *testing.T) {
	// The argument ends the flags, so main never reaches the flag that stops the child: it has to refuse the argument itself.
	// A backend that does not exist keeps a main that let the argument pass from changing a rule.
	code, stderr := testRunMainUnchecked(t, "-backend=no-such-backend", "up")
	if want := `unexpected argument "up"`; code != 2 || !strings.Contains(stderr, want) {
		t.Errorf("main -backend=no-such-backend up exited %d with stderr %q, want exit 2 with %q", code, stderr, want)
	}
}

func TestMainHelpListsTheFlags(t *testing.T) {
	code, stderr := testRunMain(t, "-h")
	if code != 0 {
		t.Errorf("main -h exited %d, want 0", code)
	}
	for _, name := range []string{"-backend", "-listen", "-bypass", "-include", "-udp-bypass-port", "-dns"} {
		if !strings.Contains(stderr, "\n  "+name+" ") {
			t.Errorf("main -h printed %q, want it to list %s", stderr, name)
		}
	}
	for _, name := range []string{"-udp", "-clean", "-reset-on-change"} {
		if !strings.Contains(stderr, "\n  "+name+"\n") {
			t.Errorf("main -h printed %q, want it to list %s", stderr, name)
		}
	}
}

func TestMainAcceptsTheBypassAndIncludeFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-bypass=default", "-bypass=10.0.0.0/8,192.168.0.1"},
		{"-bypass="},
		{"-include="},
		{"-include=10.1.0.0/16,fd00::1"},
		{"-udp-bypass-port="},
		{"-udp-bypass-port=default,4500"},
	} {
		if code, stderr := testRunMain(t, args...); code != testStopExitCode {
			t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
		}
	}
	for _, name := range []string{"-bypass", "-include"} {
		code, stderr := testRunMain(t, name+"=10.0.0.0/8,example.com")
		if want := "invalid value"; code == testStopExitCode || !strings.Contains(stderr, want) {
			t.Errorf("main %s=10.0.0.0/8,example.com exited %d with stderr %q, want the value refused", name, code, stderr)
		}
	}
}

func testPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
}

func TestPortListDefaultsUntilAFlagSetsIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "67,5353"},
		{"a value replaces them", []string{"4500"}, "4500"},
		{"a second value adds to the first", []string{"67", "65535"}, "67,65535"},
		{"default adds them to others", []string{"default,4500"}, "67,5353,4500"},
		{"an empty value alone leaves none", []string{""}, ""},
	} {
		p := newPortList([]int{67, 5353})
		for _, v := range tc.values {
			if err := p.Set(v); err != nil {
				t.Fatalf("%s: Set(%q) = %v", tc.name, v, err)
			}
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%s: after Set %q the list is %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	for _, bad := range []string{"0", "65536", "-1", "dns", "67,0"} {
		if err := newPortList(nil).Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
	// The flag package asks a zero value for its default.
	if (&list[int]{}).String() != "" {
		t.Error("a zero value has a list")
	}
}

// TestReadyAddrs checks that the ready page leaves out an address that -bypass leaves to the system, as a connection to it never reaches the handler, unless -include captures it all the same, and that the defaults bypass neither.
func TestReadyAddrs(t *testing.T) {
	if got := readyAddrs(tproxy.DefaultConfig()); !slices.Equal(got, defaultReadyAddrs) {
		t.Errorf("readyAddrs of the default config = %v, want %v", got, defaultReadyAddrs)
	}
	cfg := tproxy.Config{Bypass: testPrefixes("192.0.0.0/24")}
	if got, want := readyAddrs(cfg), []netip.Addr{netip.MustParseAddr("2001:2::8")}; !slices.Equal(got, want) {
		t.Errorf("readyAddrs with 192.0.0.0/24 bypassed = %v, want %v", got, want)
	}
	cfg.Include = testPrefixes("192.0.0.8/32")
	if got := readyAddrs(cfg); !slices.Equal(got, defaultReadyAddrs) {
		t.Errorf("readyAddrs with 192.0.0.8 included within the bypassed 192.0.0.0/24 = %v, want %v", got, defaultReadyAddrs)
	}
}

// TestDefaultBypassLeavesNAT64Captured checks that the traffic an IPv6-only network sends to the IPv4 Internet, through the NAT64 prefix, is captured by default.
func TestDefaultBypassLeavesNAT64Captured(t *testing.T) {
	nat64 := netip.MustParseAddr("64:ff9b::c000:201")
	for _, p := range tproxy.DefaultConfig().Bypass {
		if p.Contains(nat64) {
			t.Errorf("the default bypass holds %v, which leaves %v, an IPv4 host behind NAT64, uncaptured", p, nat64)
		}
	}
}

// TestMainAsTheChildReportsToItsParentAndExitsWithItsCode runs main for real as the child elevated.Run launches, in a process of the test binary:
// what main refuses, here a flag, reaches the parent over the connection, and its exit code is elevated.Run's.
func TestMainAsTheChildReportsToItsParentAndExitsWithItsCode(t *testing.T) {
	prev, prevElevated := ielevated.Launch, ielevated.IsElevated
	t.Cleanup(func() { ielevated.Launch, ielevated.IsElevated = prev, prevElevated })
	ielevated.IsElevated = func() bool { return false }
	ielevated.Launch = func(ctx context.Context, _ string, args []string) (elevate.Proc, error) {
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
	out := &syncBuffer{}
	local := func(context.Context, []string, io.Writer) error {
		t.Error("Run ran its function in a process without administrator privileges")
		return nil
	}
	err := elevated.Run(t.Context(), []string{"-ready-port=70000"}, out, local)
	if exit, ok := errors.AsType[*elevated.ExitError](err); !ok || exit.Code != 2 {
		t.Errorf("elevated.Run = %v for a child main refusing -ready-port=70000, want *elevated.ExitError (2)", err)
	}
	if want := `invalid value "70000" for flag -ready-port`; !strings.HasPrefix(out.String(), want) {
		t.Errorf("the parent was told %q, want it to begin with %q", out.String(), want)
	}

	// Past its flags, here at the flag that stops a test child, main as the child says to its parent what it would say on its standard error.
	out = &syncBuffer{}
	err = elevated.Run(t.Context(), []string{"-bypass=", testStopFlag}, out, local)
	if exit, ok := errors.AsType[*elevated.ExitError](err); !ok || exit.Code != testStopExitCode {
		t.Errorf("elevated.Run = %v for a child main stopped after its flags, want *elevated.ExitError (%d)", err, testStopExitCode)
	}
	if want := "main parsed up to " + testStopFlag; !strings.Contains(out.String(), want) {
		t.Errorf("the parent was told %q, want %q", out.String(), want)
	}
}

// testProc is a launched child that exits with err once done closes.
type testProc struct {
	done chan struct{}
	err  error
}

func (p *testProc) Wait() error {
	<-p.done
	return p.err
}
