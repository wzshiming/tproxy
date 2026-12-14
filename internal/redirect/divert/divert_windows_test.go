package divert

import (
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
)

// TestOpenWithManyNetworks opens a handle with more destinations than fit into a filter of the driver, it has to open either way. The test says which way it went, the limit is the one of the driver that is installed.
func TestOpenWithManyNetworks(t *testing.T) {
	if err := CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}

	// Single addresses with a gap between each of them, they cannot be merged.
	const networks = 2000
	passed := []int{67, 68}
	w := &Redirector{}
	var cidrs []string
	for i := range networks {
		cidrs = append(cidrs, fmt.Sprintf("11.0.%d.%d/32", i/128, i%128*2))
	}
	rules := newRuleSet(bypassed(cidrs, testRules(1080, 1081, 1053, passed...)))

	handle, err := w.open(rules, defaultPriority)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Nothing reads the handle, it must not hold on to the traffic of the machine.
	_ = handle.Close()

	if full, err := openHandle(filterOf(w.ipv6, w.mark, rules, true), defaultPriority); err == nil {
		_ = full.Close()
		t.Logf("the filter of the driver took all %d networks", networks)
	} else {
		t.Logf("the filter of the driver did not take %d networks, the loop tells them apart: %v", networks, err)
	}
}

// TestRedirectReplacesTheLoop checks that a loop that runs is replaced by one on a handle right below it, that the loop it replaces is stopped, and that the flows that were redirected are still known afterwards.
func TestRedirectReplacesTheLoop(t *testing.T) {
	if err := CheckPrivileges(); err != nil {
		t.Skipf("skipping, %v", err)
	}

	// Only the traffic to an address nothing is sent to is captured, the traffic of the machine keeps flowing while the test runs.
	destination := net.IPv4(1, 2, 3, 4).To4()
	w, err := New(spec.IPv4, mark.Mark{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer w.Close()
	elsewhere := everyNetworkBut(destination)

	if err := w.Redirect(bypassed(elsewhere, testRules(1080, 0, 0))); err != nil {
		t.Fatalf("Redirect: %v", err)
	}
	first := w.session
	if first == nil || first.priority != defaultPriority {
		t.Fatalf("the first loop runs on %+v, want a handle of the default priority", first)
	}
	redirected.open(syscall.IPPROTO_TCP, destination, nil, 50000, 443, 0, time.Now())

	if err := w.Redirect(bypassed(elsewhere, testRules(1080, 1081, 0))); err != nil {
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
	if err := w.Redirect(bypassed(elsewhere, testRules(0, 1081, 0))); err != nil {
		t.Fatalf("the third Redirect: %v", err)
	}
	third := w.session
	if third == second || third.priority != defaultPriority {
		t.Fatalf("the third loop runs with priority %d, want the default again", third.priority)
	}
	if !stopped(second) {
		t.Fatal("the loop that was replaced is still running")
	}

	// A flow the next rules do not redirect keeps the loop that redirected it running above the next one, draining, until the flow is over.
	redirected.open(syscall.IPPROTO_TCP, destination, nil, 50001, 443, 1080, time.Now())
	if err := w.Redirect(bypassed(everyNetworkBut(net.IPv4(1, 2, 3, 5).To4()), testRules(1080, 0, 0))); err != nil {
		t.Fatalf("the fourth Redirect: %v", err)
	}
	fourth := w.session
	if stopped(third) || !third.draining.Load() || !slices.Contains(w.draining, third) {
		t.Fatal("the loop of a flow the new rules do not redirect is not draining")
	}
	if stopped(fourth) || fourth.draining.Load() || fourth.priority != third.priority-1 {
		t.Fatalf("the loop of the new rules runs with priority %d, draining %v, want it right below the one that drains", fourth.priority, fourth.draining.Load())
	}
	// The flow is over, the loop that drains stops at the next check.
	redirected.forget(false)
	w.mut.Lock()
	w.checkDraining()
	w.mut.Unlock()
	if !stopped(third) || len(w.draining) != 0 {
		t.Fatal("the loop that drains is still running without a flow to reflect")
	}

	redirected.open(syscall.IPPROTO_TCP, destination, nil, 50002, 443, 1080, time.Now())
	if err := w.Redirect(bypassed(everyNetworkBut(net.IPv4(1, 2, 3, 6).To4()), testRules(1080, 0, 0))); err != nil {
		t.Fatalf("the fifth Redirect: %v", err)
	}
	if !fourth.draining.Load() {
		t.Fatal("the loop of a flow the new rules do not redirect is not draining")
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !stopped(fourth) || w.session != nil || len(w.draining) != 0 {
		t.Fatal("the loops are still running after Close")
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
	passed := []int{67, 68}
	w := &Redirector{ipv6: true}
	handle, err := openHandle(filterOf(w.ipv6, w.mark, newRuleSet(bypassed(reservedOf(true), testRules(1080, 1081, 1053, passed...))), true), defaultPriority)
	if err != nil {
		t.Fatalf("the driver did not take the filter of the reserved networks: %v", err)
	}
	_ = handle.Close()
}
