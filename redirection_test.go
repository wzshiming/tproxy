package tproxy

import (
	"reflect"
	"sync"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect"
)

// fakeRules stands in for the rules of the system, it records what it is asked for.
type fakeRules struct {
	redirect.Redirector

	mut sync.Mutex
	// redirects are the ports of every call of Redirect, the ones that failed included.
	redirects []redirect.Ports
	// failures are the results of the next calls of Redirect, in order, a call that finds none succeeds.
	failures []error
	closed   int
	closeErr error
}

func (f *fakeRules) Redirect(ports redirect.Ports) error {
	f.mut.Lock()
	defer f.mut.Unlock()
	f.redirects = append(f.redirects, ports)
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

func (f *fakeRules) failNext(errs ...error) {
	f.mut.Lock()
	defer f.mut.Unlock()
	f.failures = errs
}

func (f *fakeRules) expect(t *testing.T, closed int, redirects ...redirect.Ports) {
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
	// bypassRoutes and bypassPorts are what the last set of rules was created with.
	bypassRoutes []string
	bypassPorts  []int
	// next is the set of rules the next creation for the IPv4 traffic hands out, a test prepares the failures of rules that do not exist yet with it.
	next *fakeRules
}

func newFakeMachine() *fakeMachine {
	f := &fakeMachine{}
	f.redirection = &redirection{
		newRedirector: func(backend string, family redirect.Family, bypassRoutes []string, bypassPorts []int) (redirect.Redirector, error) {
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
			f.bypassRoutes, f.bypassPorts = bypassRoutes, bypassPorts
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
