package divert

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/reserved"
)

// TestOpenWithManyNetworks opens a handle with more bypassed networks than fit into a filter of the driver, it has to open either way. The test says which way it went, the limit is the one of the driver that is installed.
func TestOpenWithManyNetworks(t *testing.T) {
	if err := CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}

	// Single addresses with a gap between each of them, they cannot be merged.
	const networks = 2000
	w := &Redirector{bypassPorts: []int{67, 68}}
	for i := range networks {
		w.bypassCidrs = append(w.bypassCidrs, fmt.Sprintf("11.0.%d.%d/32", i/128, i%128*2))
	}

	handle, bypass, err := w.open(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053}, defaultPriority)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Nothing reads the handle, it must not hold on to the traffic of the machine.
	_ = handle.Close()

	switch len(bypass.v4) {
	case 0:
		t.Logf("the filter of the driver took all %d networks", networks)
	case networks:
		t.Logf("the filter of the driver did not take %d networks, the loop tells them apart", networks)
	default:
		t.Fatalf("open returned %d networks for the loop, want all %d or none", len(bypass.v4), networks)
	}
}

// TestRedirectReplacesTheLoop checks that a loop that runs is replaced by one on a handle right below it, that the loop it replaces is stopped, and that the flows that were redirected are still known afterwards.
func TestRedirectReplacesTheLoop(t *testing.T) {
	if err := CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}

	// Only the traffic to an address nothing is sent to is captured, the traffic of the machine keeps flowing while the test runs.
	destination := net.IPv4(1, 2, 3, 4).To4()
	w, err := New(spec.IPv4, everyNetworkBut(destination), nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer w.Close()

	if err := w.Redirect(spec.Ports{TCP: 1080}); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	first := w.session
	if first == nil || first.priority != defaultPriority {
		t.Fatalf("the first loop runs on %+v, want a handle of the default priority", first)
	}
	redirected.open(syscall.IPPROTO_TCP, destination, 50000, 443, time.Now())

	if err := w.Redirect(spec.Ports{TCP: 1080, UDP: 1081}); err != nil {
		t.Fatalf("the second Redirect: %v", err)
	}
	second := w.session
	if second == first || second.priority != first.priority-1 {
		t.Fatalf("the second loop runs with priority %d, want it right below the first one", second.priority)
	}
	if !stopped(first) {
		t.Fatal("the loop that was replaced is still running")
	}
	if stopped(second) {
		t.Fatal("the loop that replaced the first one is not running")
	}
	if port, _, ok := redirected.lookup(syscall.IPPROTO_TCP, destination, 50000); !ok || port != 443 {
		t.Fatalf("the flow of the first loop is %d, %v after it was replaced, want it kept", port, ok)
	}

	// No handle fits below the last one, the loop is stopped before the next one starts then.
	second.priority = lowestPriority
	if err := w.Redirect(spec.Ports{UDP: 1081}); err != nil {
		t.Fatalf("the third Redirect: %v", err)
	}
	third := w.session
	if third == second || third.priority != defaultPriority {
		t.Fatalf("the third loop runs with priority %d, want the default again", third.priority)
	}
	if !stopped(second) {
		t.Fatal("the loop that was replaced is still running")
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !stopped(third) || w.session != nil {
		t.Fatal("the loop is still running after Close")
	}
	if _, _, ok := redirected.lookup(syscall.IPPROTO_TCP, destination, 50000); ok {
		t.Fatal("the flows are still known after Close")
	}
}

func stopped(s *divertSession) bool {
	s.mut.Lock()
	defer s.mut.Unlock()
	return s.closed
}

// everyNetworkBut returns the networks that cover every IPv4 address but the given one, the sibling network of the address at every prefix length.
func everyNetworkBut(ip net.IP) []string {
	value := binary.BigEndian.Uint32(ip)
	networks := make([]string, 0, 32)
	for bits := 1; bits <= 32; bits++ {
		flipped := uint32(1) << (32 - bits)
		network := make(net.IP, net.IPv4len)
		binary.BigEndian.PutUint32(network, (value^flipped)&^(flipped-1))
		networks = append(networks, fmt.Sprintf("%s/%d", network, bits))
	}
	return networks
}

// TestOpenIPv6 checks that the driver takes the filter of the IPv6 traffic, with the reserved IPv6 networks.
func TestOpenIPv6(t *testing.T) {
	if err := CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}
	w := &Redirector{bypassPorts: []int{67, 68}, bypassCidrs: cidr.Strings(reserved.Prefixes()), ipv6: true}
	handle, bypass, err := w.open(spec.Ports{TCP: 1080, UDP: 1081, DNS: 1053}, defaultPriority)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	_ = handle.Close()
	if !bypass.empty() {
		t.Fatalf("the driver did not take the filter of the reserved networks, the loop got %d of them", len(bypass.v6))
	}
}
