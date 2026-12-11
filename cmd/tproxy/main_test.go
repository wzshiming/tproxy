package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	nethttp "net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/tproxy"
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
		// A main that got past its flags without administrator privileges must not prompt for them.
		launch = func(context.Context, string, []string) (elevate.Proc, error) {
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

// testCaptureLog returns what the log package writes until the test ends, without its date and time.
func testCaptureLog(t *testing.T) *syncBuffer {
	logged := &syncBuffer{}
	flags, out := log.Flags(), log.Writer()
	log.SetFlags(0)
	log.SetOutput(logged)
	t.Cleanup(func() {
		log.SetFlags(flags)
		log.SetOutput(out)
	})
	return logged
}

type failingListener struct{ err error }

func (l failingListener) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return nil, l.err
}

// testClient is the source of every flow testServeUDP serves.
var testClient = netip.MustParseAddrPort("192.168.1.7:4000")

// testServeUDP serves newHandler with dnsTarget a UDP flow to target carrying one datagram, as testServeLogged does.
func testServeUDP(t *testing.T, dnsTarget, target, until string) string {
	to := netip.MustParseAddrPort(target)
	session := flowtest.NewSession(testClient, to)
	// A DNS query for the A record of example.com: the mirror at port 53 answers nothing else.
	session.Send([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"), to)
	return testServeLogged(t, dnsTarget, flowtest.NewFlow("udp", testClient, to, session), until)
}

// testServeLogged serves f with newHandler and the space-separated DNS targets of dnsTarget through dial and listen functions of flowlog that all fail, until it logged until, and returns what it logged once ServeFlow returned.
func testServeLogged(t *testing.T, dnsTarget string, f *flowtest.Flow, until string) string {
	logged := testCaptureLog(t)
	refused := errors.New("dial refused")
	dial := flowlog.DialContext((&net.Dialer{Control: func(string, string, syscall.RawConn) error { return refused }}).DialContext, nil)
	listen := flowlog.ListenPacket(failingListener{errors.New("listen refused")}.ListenPacket, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h := newHandler(dial, listen, settings{tproxy: tproxy.DefaultConfig(), dnsTargets: strings.Fields(dnsTarget), readyPort: 80})
		h.ServeFlow(ctx, f)
	}()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logged.String(), until); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("logged %q 5s after serving a %s flow to %v, want it to hold %q", logged.String(), f.Network(), f.Target(), until)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("ServeFlow of a %s flow to %v did not return 5s after its ctx ended", f.Network(), f.Target())
	}
	return logged.String()
}

// The dials and listens of these tests all fail, so each shows as the line flowlog logs for a failure.
const (
	testFlowLine53   = "192.168.1.7:4000 -> udp 192.0.2.53:53\n"
	testDialServer   = "192.168.1.7:4000 -> tcp 192.0.2.53:53: dial tcp 192.0.2.53:53: dial refused\n"
	testDialTarget   = "192.168.1.7:4000 -> tcp 203.0.113.5:5353: dial tcp 203.0.113.5:5353: dial refused\n"
	testDialTarget2  = "192.168.1.7:4000 -> tcp 203.0.113.6:53: dial tcp 203.0.113.6:53: dial refused\n"
	testListenPacket = "192.168.1.7:4000 -> udp4 :0: listen refused\n"
)

func TestHandlerAsksServerOfUDPPort53OverTCP(t *testing.T) {
	logged := testServeUDP(t, "", "192.0.2.53:53", testDialServer)
	if !strings.HasPrefix(logged, testFlowLine53+testDialServer) {
		t.Errorf("logged %q, want first the flow's line and then the failed tcp dial %q", logged, testDialServer)
	}
}

func TestHandlerAsksTheDNSTargetForUDPPort53OverTCP(t *testing.T) {
	logged := testServeUDP(t, "203.0.113.5:5353", "192.0.2.53:53", testDialTarget)
	if !strings.HasPrefix(logged, testFlowLine53+testDialTarget) {
		t.Errorf("logged %q, want first the flow's line and then the failed tcp dial %q to the -dns target", logged, testDialTarget)
	}
}

func TestHandlerAsksTheNextDNSTargetWhenOneFails(t *testing.T) {
	logged := testServeUDP(t, "203.0.113.5:5353 203.0.113.6:53", "192.0.2.53:53", testDialTarget2)
	if !strings.HasPrefix(logged, testFlowLine53+testDialTarget+testDialTarget2) {
		t.Errorf("logged %q, want the failed tcp dial to the first -dns target and then the one to the second", logged)
	}
}

func TestHandlerDoesNotDialTCPForOtherUDPPorts(t *testing.T) {
	for _, dnsTarget := range []string{"", "203.0.113.5:5353"} {
		if logged := testServeUDP(t, dnsTarget, "192.0.2.53:5353", " closed: "); strings.Contains(logged, " -> tcp ") {
			t.Errorf("logged %q for UDP to port 5353 with -dns %q, want no tcp dial", logged, dnsTarget)
		}
	}
}

func TestHandlerListensPacketsForOtherUDPPorts(t *testing.T) {
	want := "192.168.1.7:4000 -> udp 192.0.2.53:5353\n" + testListenPacket
	if logged := testServeUDP(t, "", "192.0.2.53:5353", testListenPacket); !strings.HasPrefix(logged, want) {
		t.Errorf("logged %q for UDP to port 5353, want first the flow's line and then the failed full cone ListenPacket %q", logged, testListenPacket)
	}
}

func TestHandlerDialsTCPToTheFlowsTarget(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	to := netip.MustParseAddrPort("192.0.2.9:443")
	logged := testServeLogged(t, "", flowtest.NewFlow("tcp", testClient, to, conn), " rejected\n")
	want := "192.168.1.7:4000 -> tcp 192.0.2.9:443\n192.168.1.7:4000 -> tcp 192.0.2.9:443: dial tcp 192.0.2.9:443: dial refused\n192.168.1.7:4000 -> tcp 192.0.2.9:443 rejected\n"
	if logged != want {
		t.Errorf("logged %q, want the flow's line, its failed dial and its rejection:\n%s", logged, want)
	}
}

func TestHandlerAsksTheDNSTargetForTCPPort53(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	go peer.Write([]byte("\x00\x1d\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"))
	target := netip.MustParseAddrPort("192.0.2.53:53")
	logged := testServeLogged(t, "203.0.113.5:5353", flowtest.NewFlow("tcp", testClient, target, flowConn{conn, target}), testDialTarget)
	if !strings.HasPrefix(logged, "192.168.1.7:4000 -> tcp 192.0.2.53:53\n"+testDialTarget) {
		t.Errorf("logged %q, want first the flow's line and then the failed tcp dial %q to the -dns target", logged, testDialTarget)
	}
}

// flowConn is a conn with the addresses of a tcp flow's: its RemoteAddr testClient and its LocalAddr the target.
type flowConn struct {
	net.Conn
	target netip.AddrPort
}

func (c flowConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(testClient) }
func (c flowConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.target) }

func TestHandlerServesTheReadyPageAtTheAddressesLeftCaptured(t *testing.T) {
	testCaptureLog(t)
	var dials syncBuffer
	dial := flowlog.DialContext((&net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		fmt.Fprintln(&dials, address)
		return errors.New("dial refused")
	}}).DialContext, nil)
	h := newHandler(dial, nil, settings{tproxy: tproxy.DefaultConfig(), readyPort: 80})
	// The page moves with -ready-port.
	moved := newHandler(dial, nil, settings{tproxy: tproxy.DefaultConfig(), readyPort: 8080})
	for _, target := range []string{"192.0.0.8:80", "[2001:2::8]:80", "192.0.0.8:8080"} {
		h := h
		if strings.HasSuffix(target, ":8080") {
			h = moved
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		peer, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go h.ServeFlow(t.Context(), flowtest.NewFlow("tcp", testClient, netip.MustParseAddrPort(target), conn))
		peer.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(peer, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
		resp, err := nethttp.ReadResponse(bufio.NewReader(peer), nil)
		if err != nil {
			t.Fatalf("GET http://%s/: %v", target, err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != nethttp.StatusOK || string(body) != "ready\n" {
			t.Fatalf("GET http://%s/ = %s %q, want 200 OK and the ready page", target, resp.Status, body)
		}
	}
	if got := dials.String(); got != "" {
		t.Errorf("the ready page dialled %q, want it served without any dial", got)
	}
}

func TestHandlerRelaysTheReadyAddressThatIsBypassed(t *testing.T) {
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		conn.Close()
		peer.Close()
	})
	// A redirect backend never captures a bypassed address, but one that did must find the relay there, not a page that claims the capture works.
	logged := testCaptureLog(t)
	dial := flowlog.DialContext((&net.Dialer{Control: func(string, string, syscall.RawConn) error { return errors.New("dial refused") }}).DialContext, nil)
	cfg := tproxy.Config{Bypass: testPrefixes("192.0.0.0/24")}
	newHandler(dial, nil, settings{tproxy: cfg, readyPort: 80}).ServeFlow(t.Context(), flowtest.NewFlow("tcp", testClient, netip.MustParseAddrPort("192.0.0.8:80"), conn))
	if want := "dial tcp 192.0.0.8:80: dial refused"; !strings.Contains(logged.String(), want) {
		t.Errorf("logged %q for a flow to the bypassed ready address, want its relay, the dial %q", logged.String(), want)
	}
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
