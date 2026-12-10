//go:build darwin || windows

package tproxy_test

import (
	"bytes"
	"testing"
)

// The addresses the machine gets for TestE2EIPv6: the test destination is reached through a gateway on the default interface, which needs no answer, the packets are captured before they leave.
const (
	machineAddress6 = "2001:db8:100::2"
	gatewayAddress6 = "2001:db8:100::1"
)

// TestE2EIPv6 is TestE2ETCP and TestE2EUDP over IPv6, which is captured by default. The machine needs an IPv6 address and a route to the test destination for its traffic to reach the capture, the test adds them to the default interface for its time.
func TestE2EIPv6(t *testing.T) {
	requirePrivileges(t)
	routeIPv6Destination(t)

	fwd := startForwarder(t)
	runTProxy(t, testOptions{Dialer: fwd, UDP: true, Verbose: true})

	conn := dialDestination(t, testDestinationAddr6)
	roundTrip(t, conn, []byte("hello-tproxy-6"))
	expectDestination(t, fwd.destinations, testDestinationAddr6)

	if answer := roundTripUDP(t, testDestinationUDP6, []byte("hello-udp-6")); !bytes.Equal(answer, []byte("hello-udp-6")) {
		t.Fatalf("the answer is %q, want the echoed datagram", answer)
	}
	expectDestination(t, fwd.destinations, testDestinationUDP6)
}
