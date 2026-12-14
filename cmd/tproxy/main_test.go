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
	"github.com/wzshiming/netflow/flags"
	"github.com/wzshiming/netflow/relay"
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
			// In a child of elevated.Run, stderr is the connection to the parent: an exit with what it holds unsent may reset it on Windows, and the parent would never read it.
			if c, ok := stderr.(io.Closer); ok && stderr != io.Writer(os.Stderr) {
				c.Close()
			}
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
	for _, name := range []string{"-backend", "-listen", "-rule", "-dns"} {
		if !strings.Contains(stderr, "\n  "+name+" ") {
			t.Errorf("main -h printed %q, want it to list %s", stderr, name)
		}
	}
	for _, name := range []string{"-clean", "-reset-on-change"} {
		if !strings.Contains(stderr, "\n  "+name+"\n") {
			t.Errorf("main -h printed %q, want it to list %s", stderr, name)
		}
	}
}

func TestMainAcceptsTheRuleFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-rule="},
		{"-rule=udp->53", "-rule=default", "-rule=pass:udp->4500", "-rule=udp"},
		{"-rule=tcp->80,443,8000..8999"},
		{"-rule=tcp->10.1.0.0/16,fd00::1", "-rule=pass->@reserved,@local", "-rule=capture"},
	} {
		if code, stderr := testRunMain(t, args...); code != testStopExitCode {
			t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
		}
	}
	for _, arg := range []string{"-bypass=10.0.0.0/8", "-include=10.0.0.0/8", "-rule=tcp->10.0.0.0/8,Example.com", "-rule=icmp", "-rule=tcp->::ffff:1.2.3.4", "-rule=Office=tcp", "-rule=tcp->Office", "-rule=udp->0", "-rule=udp:53", "-rule=tcp,udp"} {
		code, stderr := testRunMain(t, arg)
		if code == testStopExitCode || !strings.Contains(stderr, "invalid value") && !strings.Contains(stderr, "flag provided but not defined") {
			t.Errorf("main %s exited %d with stderr %q, want the value refused", arg, code, stderr)
		}
	}
}

func TestMainSetFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-set=office=10.1.0.0/16,192.0.2.7,fd00::/8", "-rule=tcp->@office"},
		{"-set=a=10.0.0.0/8", "-set=b_2-x=192.0.2.1", "-rule=tcp->@a,@b_2-x,@reserved"},
		{"-set=v6=2001:db8::/32, fe80::1", "-rule=tcp->@v6:443"},
		{"-rule=udp->[::1]:53,127.0.0.1:53"},
	} {
		if code, stderr := testRunMain(t, args...); code != testStopExitCode {
			t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
		}
	}
	for _, args := range [][]string{
		{"-set=office"},
		{"-set=office="},
		{"-set=office=example.com"},
		{"-set=1office=10.0.0.0/8"},
		{"-set=office.lan=10.0.0.0/8"},
		{"-set=reserved=10.0.0.0/8"},
		{"-set=local=10.0.0.0/8"},
		{"-set=office=10.0.0.0/8", "-set=office=192.0.2.0/24"},
		{"-set=office=10.0.0.1/8"},
		{"-set=office=fe80::1%eth0"},
		{"-set=office=192.0.2.1:443"},
		{"-set=office=[2001:db8::1]"},
		{"-set=office=::ffff:0.0.0.0/80"},
		{"-set=office=::ffff:192.0.2.0/120"},
		{"-set=Office=10.0.0.0/8"},
		{"-set=tcp=10.0.0.0/8"},
	} {
		if code, stderr := testRunMainUnchecked(t, args...); code != 2 || !strings.Contains(stderr, "invalid value") {
			t.Errorf("main %q exited %d with stderr %q, want the value refused", args, code, stderr)
		}
	}
}

func TestCheckSets(t *testing.T) {
	office := tproxy.Sets{"office": testPrefixes("10.1.0.0/16")}
	for _, test := range []struct {
		rules []string
		sets  tproxy.Sets
		want  string
	}{
		{rules: []string{"tcp->@office", "pass->@reserved", "tcp"}, sets: office},
		{rules: []string{"pass->@reserved,@local", "tcp"}},
		{rules: []string{"tcp->@office"}, want: `names the set "office", which no -set gives`},
		{rules: []string{"tcp"}, sets: office, want: `no rule names the set "office"`},
		// The sources of a rule name a set as its destinations do.
		{rules: []string{"tcp<-@office"}, sets: office},
		{rules: []string{"tcp<-@office"}, want: `names the set "office", which no -set gives`},
	} {
		var cfg tproxy.Config
		for _, s := range test.rules {
			r, err := tproxy.ParseRule(s)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Rules = append(cfg.Rules, r)
		}
		cfg.Sets = test.sets
		err := checkSets(cfg)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("checkSets(%q, %v) = %v, want %q", test.rules, test.sets, err, test.want)
		}
	}
}

func TestMainMarkFlags(t *testing.T) {
	for _, args := range [][]string{{"-mark=0x10"}, {"-mark=200", "-reserved-ports=30000..30999"}, {"-reserved-ports=1..49151"}} {
		if code, stderr := testRunMain(t, args...); code != testStopExitCode {
			t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
		}
	}
	for _, arg := range []string{"-mark=0", "-mark=x", "-reserved-ports=1..2,5..6", "-reserved-ports=40000-44999", "-reserved-ports=x", "-reserved-ports=0..10", "-reserved-ports=40000..50000"} {
		if code, stderr := testRunMainUnchecked(t, arg); code != 2 || !strings.Contains(stderr, "invalid value") && !strings.Contains(stderr, "reserved ports") {
			t.Errorf("main %s exited %d with stderr %q, want the value refused", arg, code, stderr)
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

func TestRuleListDefaultsUntilAFlagSetsIt(t *testing.T) {
	defaults := []tproxy.Rule{{Network: tproxy.UDP, Ports: []tproxy.PortRange{{First: 5353, Last: 5353}}, Action: tproxy.ActionPass}, {Network: tproxy.TCP}}
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "pass:udp->5353 tcp"},
		{"a value replaces them", []string{"udp"}, "udp"},
		{"a second value adds to the first", []string{"udp->53", "capture:tcp->192.0.2.1/32:80,192.0.2.1:443"}, "udp->53 tcp->192.0.2.1:80,192.0.2.1:443"},
		{"default adds them to others", []string{"default", "udp"}, "pass:udp->5353 tcp udp"},
		{"an empty value alone leaves none", []string{""}, ""},
	} {
		l := newRuleList(defaults)
		for _, v := range tc.values {
			if err := l.Set(v); err != nil {
				t.Fatalf("%s: Set(%q) = %v", tc.name, v, err)
			}
		}
		if got := l.String(); got != tc.want {
			t.Errorf("%s: after Set %q the rules are %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	for _, bad := range []string{"0", "dns", "udp->0", "udp->53:always", "udp->53:ignore-bypass", "tcp->example.com."} {
		if err := newRuleList(nil).Set(bad); err == nil {
			t.Errorf("Set(%q) took it", bad)
		}
	}
	// The flag package asks a zero value for its default.
	if newRuleList(nil).String() != "" {
		t.Error("a zero value has rules")
	}
}

// TestReadyAddrs checks that the ready page leaves out an address a rule lets through, as a connection to it never reaches the handler, or whose port no -rule captures, and that the defaults capture both.
func TestReadyAddrs(t *testing.T) {
	if got := readyAddrs(tproxy.DefaultConfig(), 80); !slices.Equal(got, defaultReadyAddrs) {
		t.Errorf("readyAddrs of the default config = %v, want %v", got, defaultReadyAddrs)
	}
	cfg := tproxy.Config{Rules: append([]tproxy.Rule{{Destinations: testPrefixes("192.0.0.0/24"), Action: tproxy.ActionPass}}, tproxy.DefaultRules()...)}
	if got, want := readyAddrs(cfg, 80), []netip.Addr{netip.MustParseAddr("2001:2::8")}; !slices.Equal(got, want) {
		t.Errorf("readyAddrs with 192.0.0.0/24 let through = %v, want %v", got, want)
	}
	cfg.Rules = append([]tproxy.Rule{{Network: tproxy.TCP, Destinations: testPrefixes("192.0.0.8/32")}}, cfg.Rules...)
	if got := readyAddrs(cfg, 80); !slices.Equal(got, defaultReadyAddrs) {
		t.Errorf("readyAddrs with 192.0.0.8 captured before 192.0.0.0/24 is let through = %v, want %v", got, defaultReadyAddrs)
	}
	cfg.Rules = []tproxy.Rule{{Network: tproxy.TCP, Ports: []tproxy.PortRange{{First: 443, Last: 443}}}}
	if got := readyAddrs(cfg, 80); len(got) != 0 {
		t.Errorf("readyAddrs of rules that capture TCP to port 443 alone = %v, want none for port 80", got)
	}
	if got := readyAddrs(cfg, 443); !slices.Equal(got, defaultReadyAddrs) {
		t.Errorf("readyAddrs of rules that capture TCP to port 443 = %v, want %v for port 443", got, defaultReadyAddrs)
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
	err = elevated.Run(t.Context(), []string{"-rule=", testStopFlag}, out, local)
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

// TestCheckDNSFlags checks that a -dns flag is refused while no rule captures the DNS queries over UDP, and only then.
func TestCheckDNSFlags(t *testing.T) {
	rules := func(texts ...string) []tproxy.Rule {
		var rules []tproxy.Rule
		for _, text := range texts {
			r, err := tproxy.ParseRule(text)
			if err != nil {
				t.Fatalf("ParseRule(%q): %v", text, err)
			}
			rules = append(rules, r)
		}
		return rules
	}
	for _, test := range []struct {
		args  []string
		rules []tproxy.Rule
		ok    bool
	}{
		{nil, tproxy.DefaultRules(), true},
		{[]string{"-udp-idle", "1s"}, tproxy.DefaultRules(), true},
		{[]string{"-dns", "1.1.1.1:53"}, tproxy.DefaultRules(), false},
		{[]string{"-dns-idle", "1s"}, tproxy.DefaultRules(), false},
		{[]string{"-dns-filter-ipv6"}, tproxy.DefaultRules(), false},
		{[]string{"-dns-filter-ipv4"}, rules("udp"), true},
		{[]string{"-dns-cache-size", "0"}, rules("tcp->53"), false},
		{[]string{"-dns", "1.1.1.1:53"}, rules("pass:udp->53", "tcp"), false},
		{[]string{"-dns", "1.1.1.1:53"}, append(rules("udp->53"), tproxy.DefaultRules()...), true},
		{[]string{"-dns-stale", "1h"}, rules("udp"), true},
		{[]string{"-dns-stale", "1h"}, rules("->50..60"), true},
	} {
		fs := flag.NewFlagSet("tproxy", flag.ContinueOnError)
		var c relay.Config
		flags.Relay(fs, &c)
		if err := fs.Parse(test.args); err != nil {
			t.Fatalf("Parse(%q): %v", test.args, err)
		}
		err := checkDNSFlags(fs, test.rules)
		if (err == nil) != test.ok {
			t.Errorf("checkDNSFlags(%q, %v) = %v, want ok %v", test.args, test.rules, err, test.ok)
		}
	}
}

// TestExplain checks what -explain prints, here with the backend of another platform: the explanation of the rules, see tproxy.Explain.
func TestExplain(t *testing.T) {
	var out strings.Builder
	r, err := tproxy.ParseRule("tcp")
	if err != nil {
		t.Fatal(err)
	}
	cfg := tproxy.Config{Backend: "windivert", Rules: []tproxy.Rule{r}}
	if err := explain(&out, cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "backend: windivert\n") || !strings.Contains(out.String(), "# WinDivertOpen(") {
		t.Errorf("explain printed:\n%s", out.String())
	}
	if err := explain(&out, tproxy.Config{Backend: "no-such-backend", Rules: cfg.Rules}); err == nil {
		t.Error("explain of a backend that does not exist succeeded")
	}
}
