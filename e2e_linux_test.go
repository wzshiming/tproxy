package tproxy_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/tproxy"
)

// The tests of this file need a second machine: a destination that answers for
// real, or a client that connects from the network. They build a network of
// their own out of two namespaces. The machine namespace is the machine whose
// traffic is captured, it reaches everything through the network namespace like
// a machine reaches the internet through its gateway, and the network namespace
// holds the test destination. A test starts itself again in the namespace of
// each side.
const (
	// sideEnv tells a run of a test which side of it to be.
	sideEnv = "TPROXY_E2E_SIDE"

	machineNS = "tproxy-e2e-machine"
	networkNS = "tproxy-e2e-network"

	machineAddress = "198.51.100.2"
	gatewayAddress = "198.51.100.1"

	// machineServerAddr is where the machine serves the clients of the network.
	machineServerAddr = machineAddress + ":7003"

	// sideReady is what the side that serves prints once the other can start.
	sideReady = "the side is ready"
)

// TestE2EServePacketUnsupported checks what a program is told that asks for
// the UDP traffic on Linux, the iptables backend does not redirect it yet. The
// answer is the same whatever the socket is and whoever asks, a program that
// serves the connections as well goes on without the datagrams, and the Serve
// that runs next to the call is not disturbed.
func TestE2EServePacketUnsupported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	servePacket := func(t *testing.T, address string) {
		t.Helper()
		pc, err := net.ListenPacket("udp", address)
		if err != nil {
			t.Fatalf("failed to listen for UDP on %s: %v", address, err)
		}
		err = tproxy.ServePacket(ctx, pc, tproxy.Options{Logger: testLogger(t)})
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("ServePacket returned %v, want an error that wraps errors.ErrUnsupported", err)
		}
		t.Logf("ServePacket: %v", err)
		if _, _, err := pc.ReadFrom(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ReadFrom after ServePacket returned: %v, want net.ErrClosed", err)
		}
	}

	// This part needs no privileges, nothing is changed.
	for _, address := range []string{tproxy.ListenAddr, "0.0.0.0:0"} {
		t.Run("on "+address, func(t *testing.T) {
			servePacket(t, address)
		})
	}

	requirePrivileges(t)
	requireSystemRestored(t)

	t.Run("Run with UDP", func(t *testing.T) {
		err := tproxy.Run(ctx, tproxy.Options{UDP: true, Logger: testLogger(t), Bypass: bypassAllExcept(t, testDestination)})
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("Run returned %v, want an error that wraps errors.ErrUnsupported", err)
		}
		requireSystemRestored(t)
	})

	t.Run("next to Serve", func(t *testing.T) {
		ln, err := net.Listen("tcp", tproxy.ListenAddr)
		if err != nil {
			t.Fatalf("failed to listen on %s: %v", tproxy.ListenAddr, err)
		}
		fwd := startForwarder(t)
		startTProxy(t, tproxy.Options{Dialer: fwd}, func(ctx context.Context, opts tproxy.Options) error {
			return tproxy.Serve(ctx, ln, opts)
		})
		conn := dialDestination(t, testDestinationAddr)
		roundTrip(t, conn, []byte("hello-before"))
		expectDestination(t, fwd.destinations, testDestinationAddr)

		servePacket(t, tproxy.ListenAddr)

		requireRedirectionInstalled(t)
		roundTrip(t, conn, []byte("hello-after"))
		roundTrip(t, dialDestination(t, testDestinationAddr), []byte("hello-new-connection"))
		expectDestination(t, fwd.destinations, testDestinationAddr)
	})
}

// TestE2EDirect checks the default of Options.Dialer, a captured flow is
// forwarded straight to the destination it was meant for.
//
// The destination has to answer for that, and it can be neither a bypassed
// address nor an address of the machine, such a flow is not captured in the
// first place.
func TestE2EDirect(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "destination":
		serveDestination(t)
		return
	case "machine":
		dialDirect(t)
		return
	}

	side := twoMachines(t)
	runSides(t, side(networkNS, "destination"), side(machineNS, "machine"))
}

// TestE2EInbound checks that a connection a client on the network opens to a
// server of the machine is left alone. The client connects from the test
// destination, the one address whose traffic is captured: what the machine
// sends to it is redirected when a program of the machine opens the
// connection, and has to leave untouched when it answers the client.
func TestE2EInbound(t *testing.T) {
	switch os.Getenv(sideEnv) {
	case "machine":
		serveInbound(t)
		return
	case "client":
		dialInbound(t)
		return
	}

	side := twoMachines(t)
	runSides(t, side(machineNS, "machine"), side(networkNS, "client"))
}

// twoMachines builds the network of the test and returns how a side of the
// test is started in it.
func twoMachines(t *testing.T) (side func(ns, role string) *exec.Cmd) {
	t.Helper()
	requirePrivileges(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skipf("skipping, the ip command is required: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to find the test binary: %v", err)
	}

	ip := func(args ...string) error {
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Logf("ip %s: %s: %v", strings.Join(args, " "), bytes.TrimSpace(out), err)
		}
		return err
	}
	remove := func() {
		for _, ns := range []string{machineNS, networkNS} {
			_ = exec.Command("ip", "netns", "del", ns).Run()
		}
	}
	// A run that was killed leaves its namespaces behind.
	remove()
	if err := ip("netns", "add", machineNS); err != nil {
		t.Skip("skipping, network namespaces are not available")
	}
	t.Cleanup(remove)

	for _, args := range [][]string{
		{"netns", "add", networkNS},
		{"link", "add", "tproxy0", "netns", machineNS, "type", "veth", "peer", "name", "tproxy1", "netns", networkNS},
		{"-n", machineNS, "link", "set", "lo", "up"},
		{"-n", machineNS, "link", "set", "tproxy0", "up"},
		{"-n", machineNS, "addr", "add", machineAddress + "/30", "dev", "tproxy0"},
		{"-n", machineNS, "route", "add", "default", "via", gatewayAddress},
		{"-n", networkNS, "link", "set", "lo", "up"},
		{"-n", networkNS, "link", "set", "tproxy1", "up"},
		{"-n", networkNS, "addr", "add", gatewayAddress + "/30", "dev", "tproxy1"},
		{"-n", networkNS, "addr", "add", testDestination + "/32", "dev", "lo"},
	} {
		if err := ip(args...); err != nil {
			t.Fatal("failed to set up the network of the test")
		}
	}

	name := t.Name()
	return func(ns, role string) *exec.Cmd {
		cmd := exec.Command("ip", "netns", "exec", ns, self, "-test.run=^"+name+"$", "-test.v")
		cmd.Env = append(os.Environ(), sideEnv+"="+role)
		return cmd
	}
}

// runSides starts the side that serves, runs the other one once the first says
// it is ready, and lets the first one finish after that. Both have to pass.
func runSides(t *testing.T, serving, driving *exec.Cmd) {
	t.Helper()

	// The side that serves runs until its input is closed.
	stdin, err := serving.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := serving.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	serving.Stderr = serving.Stdout
	if err := serving.Start(); err != nil {
		t.Fatalf("failed to start the side that serves: %v", err)
	}

	var output bytes.Buffer
	ready := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		reader := bufio.NewReader(stdout)
		announced := false
		for {
			line, err := reader.ReadString('\n')
			output.WriteString(line)
			if !announced && strings.Contains(line, sideReady) {
				announced = true
				close(ready)
			}
			if err != nil {
				return
			}
		}
	}()
	finish := func() {
		stdin.Close()
		select {
		case <-exited:
		case <-time.After(30 * time.Second):
			_ = serving.Process.Kill()
			<-exited
		}
		err := serving.Wait()
		t.Logf("the side that serves:\n%s", output.Bytes())
		if err != nil {
			t.Errorf("the side that serves failed: %v", err)
		}
	}

	select {
	case <-ready:
	case <-exited:
		finish()
		t.Fatal("the side that serves stopped before it was ready")
	case <-time.After(30 * time.Second):
		finish()
		t.Fatal("the side that serves was not ready in time")
	}

	out, err := driving.CombinedOutput()
	t.Logf("the other side:\n%s", out)
	if err != nil {
		t.Errorf("the other side failed: %v", err)
	}
	finish()
}

// serveUntilDone tells the test that the other side can start, and returns
// when the other side is done.
func serveUntilDone() {
	os.Stdout.WriteString(sideReady + "\n")
	io.Copy(io.Discard, os.Stdin)
}

// serveGreeting greets every connection with the address the connection comes
// from, and echoes what it receives after that.
func serveGreeting(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			if _, err := io.WriteString(conn, conn.RemoteAddr().String()+"\n"); err != nil {
				return
			}
			io.Copy(conn, conn)
		}()
	}
}

// greetedEcho reads the greeting of serveGreeting, the address the server saw
// the connection come from, and sends a payload larger than the buffers of the
// path through the echo behind it.
func greetedEcho(t *testing.T, conn net.Conn) (seen string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(conn)
	seen, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("the server did not answer: %v", err)
	}

	payload := bytes.Repeat([]byte("0123456789abcdef"), 16*1024) // 256 KiB
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, got); err != nil {
		t.Fatalf("failed to read the echo: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("failed to write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the echo is not what was sent")
	}
	return strings.TrimSpace(seen)
}

// serveDestination is the test destination, answering for real.
func serveDestination(t *testing.T) {
	ln, err := net.Listen("tcp", testDestinationAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", testDestinationAddr, err)
	}
	defer ln.Close()
	go serveGreeting(ln)

	serveUntilDone()
}

// dialDirect is the machine whose traffic is captured. Its connection reaches
// the destination either way, with or without the proxy, what tells them apart
// is the address the destination sees: the one of the client when the
// connection was left alone, and the one of the socket the proxy opened for it
// when it was captured and forwarded. A connection of the proxy that is
// captured in turn never arrives at all.
func dialDirect(t *testing.T) {
	requirePrivileges(t)
	runTProxy(t, tproxy.Options{Verbose: true})

	conn := dialDestination(t, testDestinationAddr)
	seen := greetedEcho(t, conn)
	if seen == conn.LocalAddr().String() {
		t.Fatalf("the destination saw the client itself at %s, the connection was not captured", seen)
	}
	t.Logf("the client is %s, the destination was reached from %s", conn.LocalAddr(), seen)
}

// serveInbound is the machine whose traffic is captured, serving the clients of
// the network while it is.
func serveInbound(t *testing.T) {
	requirePrivileges(t)

	fwd := startForwarder(t)
	runTProxy(t, tproxy.Options{Dialer: fwd, Verbose: true})

	ln, err := net.Listen("tcp", machineServerAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", machineServerAddr, err)
	}
	defer ln.Close()
	go serveGreeting(ln)

	// What a program of the machine opens to the address of the client is
	// captured all the while.
	conn := dialDestination(t, testDestinationAddr)
	roundTrip(t, conn, []byte("hello-tproxy"))
	expectDestination(t, fwd.destinations, testDestinationAddr)

	serveUntilDone()

	// The proxy was never asked to forward what the server answered.
	expectNoDestination(t, fwd.destinations, 0)
}

// dialInbound is the client on the network. Its connection only comes up when
// the answers of the server reach it the way the server sent them, and the
// server then sees it at its own address.
func dialInbound(t *testing.T) {
	dialer := net.Dialer{
		Timeout:   10 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(testDestination)},
	}
	conn, err := dialer.Dial("tcp", machineServerAddr)
	if err != nil {
		t.Fatalf("failed to connect to the server of the machine: %v", err)
	}
	defer conn.Close()

	if seen := greetedEcho(t, conn); seen != conn.LocalAddr().String() {
		t.Fatalf("the server saw the client at %s, the client is %s", seen, conn.LocalAddr())
	}
	t.Logf("the server of the machine answered the client at %s", conn.LocalAddr())
}
