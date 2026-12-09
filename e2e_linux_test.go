package tproxy_test

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/tproxy"
)

const (
	// directRoleEnv tells a run of TestE2EDirect which side of the test it is,
	// the test starts itself again in the network namespace of each side.
	directRoleEnv = "TPROXY_E2E_DIRECT"

	directClientNS = "tproxy-e2e-client"
	directServerNS = "tproxy-e2e-server"
)

// TestE2EDirect checks the default of Options.Dialer, a captured flow is
// forwarded straight to the destination it was meant for.
//
// The destination has to answer for that, and it can be neither a bypassed
// address nor an address of the machine, such a flow is not captured in the
// first place. So the test builds a network of its own out of two namespaces:
// the server namespace holds the test destination, the client namespace runs
// the proxy and the client, and reaches the destination through the server
// namespace like a machine reaches the internet through its gateway.
func TestE2EDirect(t *testing.T) {
	switch os.Getenv(directRoleEnv) {
	case "server":
		serveDirect(t)
		return
	case "client":
		dialDirect(t)
		return
	}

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
		for _, ns := range []string{directClientNS, directServerNS} {
			_ = exec.Command("ip", "netns", "del", ns).Run()
		}
	}
	// A run that was killed leaves its namespaces behind.
	remove()
	if err := ip("netns", "add", directClientNS); err != nil {
		t.Skip("skipping, network namespaces are not available")
	}
	t.Cleanup(remove)

	for _, args := range [][]string{
		{"netns", "add", directServerNS},
		{"link", "add", "tproxy0", "netns", directClientNS, "type", "veth", "peer", "name", "tproxy1", "netns", directServerNS},
		{"-n", directClientNS, "link", "set", "lo", "up"},
		{"-n", directClientNS, "link", "set", "tproxy0", "up"},
		{"-n", directClientNS, "addr", "add", "198.51.100.2/30", "dev", "tproxy0"},
		{"-n", directClientNS, "route", "add", "default", "via", "198.51.100.1"},
		{"-n", directServerNS, "link", "set", "lo", "up"},
		{"-n", directServerNS, "link", "set", "tproxy1", "up"},
		{"-n", directServerNS, "addr", "add", "198.51.100.1/30", "dev", "tproxy1"},
		{"-n", directServerNS, "addr", "add", testDestination + "/32", "dev", "lo"},
	} {
		if err := ip(args...); err != nil {
			t.Fatal("failed to set up the network of the test")
		}
	}

	side := func(ns, role string) *exec.Cmd {
		cmd := exec.Command("ip", "netns", "exec", ns, self, "-test.run=^TestE2EDirect$", "-test.v")
		cmd.Env = append(os.Environ(), directRoleEnv+"="+role)
		return cmd
	}

	// The server runs until its input is closed, and says when it listens.
	server := side(directServerNS, "server")
	stdin, err := server.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := server.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("failed to start the server side: %v", err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = server.Wait()
	})
	ready := make(chan bool, 1)
	go func() {
		lines := bufio.NewScanner(stdout)
		for lines.Scan() {
			if strings.Contains(lines.Text(), directReady) {
				ready <- true
				break
			}
		}
		io.Copy(io.Discard, stdout)
	}()
	select {
	case <-ready:
	case <-time.After(30 * time.Second):
		t.Fatal("the server side did not start in time")
	}

	out, err := side(directClientNS, "client").CombinedOutput()
	t.Logf("the client side:\n%s", out)
	if err != nil {
		t.Fatalf("the client side failed: %v", err)
	}
}

// directReady is what the server side prints once it listens.
const directReady = "the destination is listening"

// serveDirect is the destination. It greets every connection with the address
// the connection comes from, and echoes what it receives after that.
func serveDirect(t *testing.T) {
	ln, err := net.Listen("tcp", testDestinationAddr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %v", testDestinationAddr, err)
	}
	defer ln.Close()
	go func() {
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
	}()

	os.Stdout.WriteString(directReady + "\n")
	io.Copy(io.Discard, os.Stdin)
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
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(conn)
	seen, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("the destination did not answer: %v", err)
	}
	seen = strings.TrimSpace(seen)
	if seen == conn.LocalAddr().String() {
		t.Fatalf("the destination saw the client itself at %s, the connection was not captured", seen)
	}
	t.Logf("the client is %s, the destination was reached from %s", conn.LocalAddr(), seen)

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
}
