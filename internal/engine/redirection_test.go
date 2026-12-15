package engine

import (
	"reflect"
	"sync"
	"testing"

	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect"
)

// testPorts are the local ports rules redirect to: TCP that of the TCP traffic, UDP that of the datagrams to every port and DNS that of the DNS queries, 0 for none.
type testPorts struct {
	TCP, UDP, DNS int
}

// portsOf returns the ports rules redirect to, see testPorts.
func portsOf(rules redirect.Rules) testPorts {
	var ports testPorts
	for _, r := range rules {
		switch {
		case r.To == 0:
		case r.Network == redirect.TCP:
			ports.TCP = r.To
		case r.Single() == 53:
			ports.DNS = r.To
		case len(r.Ports) == 0:
			ports.UDP = r.To
		}
	}
	return ports
}

// The rules of the tests.
var (
	ruleTCP = rule.Rule{Network: rule.TCP}
	ruleUDP = rule.Rule{Network: rule.UDP}
	// ruleDNS captures the DNS queries whatever server they are sent to.
	ruleDNS = rule.Rule{Network: rule.UDP, Ports: []rule.PortRange{{First: 53, Last: 53}}}
)

// testRules returns the rules that capture the TCP traffic, the UDP traffic with udp and the DNS queries with dns.
func testRules(udp, dns bool) []rule.Rule {
	rules := []rule.Rule{ruleTCP}
	if dns {
		rules = append(rules, ruleDNS)
	}
	if udp {
		rules = append(rules, ruleUDP)
	}
	return rules
}

// fakeRules stands in for the rules of the system, it records what it is asked for.
type fakeRules struct {
	redirect.Redirector

	mut sync.Mutex
	// redirects are the ports of the rules of every call of Redirect, the ones that failed included.
	redirects []testPorts
	// failures are the results of the next calls of Redirect, in order, a call that finds none succeeds.
	failures []error
	closed   int
	closeErr error
}

func (f *fakeRules) Redirect(rules redirect.Rules) error {
	f.mut.Lock()
	defer f.mut.Unlock()
	f.redirects = append(f.redirects, portsOf(rules))
	if len(f.failures) == 0 {
		return nil
	}
	err := f.failures[0]
	f.failures = f.failures[1:]
	return err
}

func (f *fakeRules) Close() error {
	f.mut.Lock()
	defer f.mut.Unlock()
	f.closed++
	return f.closeErr
}

func (f *fakeRules) expect(t *testing.T, closed int, redirects ...testPorts) {
	t.Helper()
	f.mut.Lock()
	defer f.mut.Unlock()
	if !reflect.DeepEqual(f.redirects, redirects) {
		t.Errorf("the rules were asked to redirect to %+v, want %+v", f.redirects, redirects)
	}
	if f.closed != closed {
		t.Errorf("the rules were removed %d times, want %d", f.closed, closed)
	}
}

// fakeMachine is a redirection on rules that are not real, it keeps every set of rules the redirection created.
type fakeMachine struct {
	*redirection
	createdMut sync.Mutex
	// created are the sets of rules of the IPv4 traffic, created6 those of the IPv6 traffic.
	created, created6 []*fakeRules
	// next is the set of rules the next creation for the IPv4 traffic hands out, a test prepares the failures of rules that do not exist yet with it.
	next *fakeRules
}

func newFakeMachine() *fakeMachine {
	f := &fakeMachine{}
	f.redirection = &redirection{
		newRedirector: func(backend string, family redirect.Family, m mark.Mark, gateway bool) (redirect.Redirector, error) {
			f.createdMut.Lock()
			defer f.createdMut.Unlock()
			if family == redirect.IPv6 {
				rules := &fakeRules{}
				f.created6 = append(f.created6, rules)
				return rules, nil
			}
			rules := f.next
			if rules == nil {
				rules = &fakeRules{}
			}
			f.next = nil
			f.created = append(f.created, rules)
			return rules, nil
		},
	}
	return f
}

func (f *fakeMachine) rulesCreated(t *testing.T, want int) *fakeRules {
	t.Helper()
	f.createdMut.Lock()
	defer f.createdMut.Unlock()
	if len(f.created) != want {
		t.Fatalf("%d sets of rules were created, want %d", len(f.created), want)
	}
	return f.created[want-1]
}
