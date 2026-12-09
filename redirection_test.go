package tproxy

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/wzshiming/tproxy/internal/redirect"
)

// fakeRules stands in for the rules of the system, it records what the
// redirection asks for.
type fakeRules struct {
	redirect.Redirector

	mut sync.Mutex
	// redirects are the ports of every call of Redirect, the ones that failed
	// included.
	redirects []redirect.Ports
	// failures are the results of the next calls of Redirect, in order, a call
	// that finds none succeeds.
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

// fakeMachine is a redirection on rules that are not real, it keeps every set
// of rules the redirection created.
type fakeMachine struct {
	*redirection
	createdMut sync.Mutex
	created    []*fakeRules
	// bypassRoutes and bypassPorts are what the last set of rules was created
	// with.
	bypassRoutes []string
	bypassPorts  []int
	// next is the set of rules the next creation hands out, a test prepares
	// the failures of rules that do not exist yet with it.
	next *fakeRules
}

func newFakeMachine() *fakeMachine {
	f := &fakeMachine{}
	f.redirection = &redirection{
		newRedirector: func(bypassRoutes []string, bypassPorts []int) (redirect.Redirector, error) {
			f.createdMut.Lock()
			defer f.createdMut.Unlock()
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

const (
	testDNS      = "8.8.8.8:53"
	testOtherDNS = "9.9.9.9:53"
)

var (
	testStream = redirect.Ports{TCP: 1080, DNS: 5300}
	testPacket = redirect.Ports{UDP: 1081, DNS: 5301}
)

// TestRedirectionIsShared checks the calls of a program that serves the
// connections and the datagrams separately: the second one adds its relay to
// the rules of the first one, each one takes its own out again when it stops,
// whichever stops first, and the last one removes the rules.
func TestRedirectionIsShared(t *testing.T) {
	opts := Options{Bypass: []string{"10.0.0.0/8"}, UDPBypassPorts: []int{4500}}

	for _, test := range []struct {
		name string
		// first and second are the ports of the calls in the order they join.
		first, second redirect.Ports
		// merged is what the rules redirect to while both run.
		merged redirect.Ports
		// firstLeft and secondLeft are what is left when one of them stops.
		firstLeft, secondLeft redirect.Ports
	}{
		{
			name:   "the listener first",
			first:  testStream,
			second: testPacket,
			merged: redirect.Ports{TCP: 1080, UDP: 1081, DNS: 5300},
			// The DNS relay belongs to the call that brought it.
			firstLeft:  redirect.Ports{UDP: 1081},
			secondLeft: redirect.Ports{TCP: 1080, DNS: 5300},
		},
		{
			name:       "the socket first",
			first:      testPacket,
			second:     testStream,
			merged:     redirect.Ports{TCP: 1080, UDP: 1081, DNS: 5301},
			firstLeft:  redirect.Ports{TCP: 1080},
			secondLeft: redirect.Ports{UDP: 1081, DNS: 5301},
		},
	} {
		for _, firstStopsFirst := range []bool{true, false} {
			name := test.name + ", stops last"
			if firstStopsFirst {
				name = test.name + ", stops first"
			}
			t.Run(name, func(t *testing.T) {
				machine := newFakeMachine()

				firstRules, first, err := machine.join(opts, test.first, testDNS)
				if err != nil {
					t.Fatalf("the first call failed to join: %v", err)
				}
				secondRules, second, err := machine.join(opts, test.second, testDNS)
				if err != nil {
					t.Fatalf("the second call failed to join: %v", err)
				}
				rules := machine.rulesCreated(t, 1)
				if firstRules != redirect.Redirector(rules) || secondRules != redirect.Redirector(rules) {
					t.Fatal("the two calls were not handed the same rules")
				}
				if !reflect.DeepEqual(machine.bypassRoutes, opts.Bypass) || !reflect.DeepEqual(machine.bypassPorts, opts.UDPBypassPorts) {
					t.Fatalf("the rules were created with %v and %v, want the bypass list of the options", machine.bypassRoutes, machine.bypassPorts)
				}
				if first.ports != test.first {
					t.Errorf("the first call holds %+v, want %+v", first.ports, test.first)
				}
				// The queries are relayed by the relay of the first call.
				shared := test.second
				shared.DNS = 0
				if second.ports != shared {
					t.Errorf("the second call holds %+v, want %+v", second.ports, shared)
				}
				rules.expect(t, 0, test.first, test.merged)

				early, late, left := first, second, test.firstLeft
				if !firstStopsFirst {
					early, late, left = second, first, test.secondLeft
				}
				if removed, err := machine.leave(early); removed || err != nil {
					t.Fatalf("leave = %v, %v, want the rules to stay for the other call", removed, err)
				}
				rules.expect(t, 0, test.first, test.merged, left)

				if removed, err := machine.leave(late); !removed || err != nil {
					t.Fatalf("leave = %v, %v, want the last call to remove the rules", removed, err)
				}
				rules.expect(t, 1, test.first, test.merged, left)

				select {
				case err := <-first.lost:
					t.Errorf("the first call was told the rules were lost: %v", err)
				case err := <-second.lost:
					t.Errorf("the second call was told the rules were lost: %v", err)
				default:
				}

				// The next call starts from nothing.
				if _, _, err := machine.join(opts, testStream, testOtherDNS); err != nil {
					t.Fatalf("a call after the rules were removed failed to join: %v", err)
				}
				machine.rulesCreated(t, 2).expect(t, 0, testStream)
			})
		}
	}
}

// TestRedirectionConflicts checks the calls that cannot run next to the one
// that does, they are refused and the rules stay as they are.
func TestRedirectionConflicts(t *testing.T) {
	opts := Options{Bypass: []string{"10.0.0.0/8", "192.168.0.0/16"}, UDPBypassPorts: []int{4500, 500}}

	for _, test := range []struct {
		name  string
		opts  Options
		ports redirect.Ports
		dns   string
	}{
		{name: "a second listener", opts: opts, ports: redirect.Ports{TCP: 2080}},
		{name: "a second listener with a socket", opts: opts, ports: redirect.Ports{TCP: 2080, UDP: 2081}},
		{name: "another DNS server", opts: opts, ports: testPacket, dns: testOtherDNS},
		{name: "other bypass networks", opts: Options{Bypass: []string{"10.0.0.0/8"}, UDPBypassPorts: opts.UDPBypassPorts}, ports: testPacket, dns: testDNS},
		{name: "other bypass ports", opts: Options{Bypass: opts.Bypass}, ports: testPacket, dns: testDNS},
	} {
		t.Run(test.name, func(t *testing.T) {
			machine := newFakeMachine()
			_, running, err := machine.join(opts, testStream, testDNS)
			if err != nil {
				t.Fatalf("the first call failed to join: %v", err)
			}

			_, _, err = machine.join(test.opts, test.ports, test.dns)
			if err == nil {
				t.Fatal("the call should be refused")
			}
			t.Logf("join: %v", err)

			rules := machine.rulesCreated(t, 1)
			rules.expect(t, 0, testStream)
			if removed, err := machine.leave(running); !removed || err != nil {
				t.Fatalf("leave = %v, %v, want the call that runs to remove the rules", removed, err)
			}
			rules.expect(t, 1, testStream)
		})
	}

	t.Run("a second socket", func(t *testing.T) {
		machine := newFakeMachine()
		if _, _, err := machine.join(opts, testPacket, testDNS); err != nil {
			t.Fatalf("the first call failed to join: %v", err)
		}
		if _, _, err := machine.join(opts, redirect.Ports{UDP: 2081}, ""); err == nil {
			t.Fatal("the call should be refused")
		}
		machine.rulesCreated(t, 1).expect(t, 0, testPacket)
	})

	// The same networks and ports in another order are the same bypass list.
	t.Run("the same bypass list", func(t *testing.T) {
		machine := newFakeMachine()
		if _, _, err := machine.join(opts, redirect.Ports{TCP: 1080}, ""); err != nil {
			t.Fatalf("the first call failed to join: %v", err)
		}
		same := Options{Bypass: []string{"192.168.0.0/16", "10.0.0.0/8", "10.0.0.0/8"}, UDPBypassPorts: []int{500, 4500}}
		if _, _, err := machine.join(same, redirect.Ports{UDP: 1081}, ""); err != nil {
			t.Fatalf("the second call failed to join: %v", err)
		}
		machine.rulesCreated(t, 1).expect(t, 0, redirect.Ports{TCP: 1080}, redirect.Ports{TCP: 1080, UDP: 1081})
	})
}

// TestRedirectionFirstCallFails checks that rules that could not be installed
// are removed again, an installation may fail half way.
func TestRedirectionFirstCallFails(t *testing.T) {
	machine := newFakeMachine()
	failed := errors.New("the packet filter said no")
	machine.next = &fakeRules{failures: []error{failed}}

	if _, _, err := machine.join(Options{}, testStream, testDNS); !errors.Is(err, failed) {
		t.Fatalf("join = %v, want the error of the rules", err)
	}
	machine.rulesCreated(t, 1).expect(t, 1, testStream)

	if _, _, err := machine.join(Options{}, testStream, testDNS); err != nil {
		t.Fatalf("a call after the failure failed to join: %v", err)
	}
	machine.rulesCreated(t, 2).expect(t, 0, testStream)
}

// TestRedirectionSecondCallFails checks that a call that cannot add its relay
// to the rules leaves the call that runs with the rules it had.
func TestRedirectionSecondCallFails(t *testing.T) {
	machine := newFakeMachine()
	_, running, err := machine.join(Options{}, testStream, testDNS)
	if err != nil {
		t.Fatalf("the first call failed to join: %v", err)
	}
	rules := machine.rulesCreated(t, 1)

	failed := errors.New("the packet filter said no")
	rules.failNext(failed)
	if _, _, err := machine.join(Options{}, testPacket, testDNS); !errors.Is(err, failed) {
		t.Fatalf("join = %v, want the error of the rules", err)
	}
	merged := redirect.Ports{TCP: 1080, UDP: 1081, DNS: 5300}
	rules.expect(t, 0, testStream, merged, testStream)
	select {
	case err := <-running.lost:
		t.Fatalf("the call that runs was told the rules were lost: %v", err)
	default:
	}

	// The call that failed left nothing behind, it may try again.
	_, second, err := machine.join(Options{}, testPacket, testDNS)
	if err != nil {
		t.Fatalf("the second attempt failed to join: %v", err)
	}
	rules.expect(t, 0, testStream, merged, testStream, merged)
	if removed, err := machine.leave(second); removed || err != nil {
		t.Fatalf("leave = %v, %v, want the rules to stay", removed, err)
	}
	if removed, err := machine.leave(running); !removed || err != nil {
		t.Fatalf("leave = %v, %v, want the rules to be removed", removed, err)
	}
	rules.expect(t, 1, testStream, merged, testStream, merged, testStream)
}

// TestRedirectionCannotBeRestored checks the rules that can neither be changed
// nor put back: nothing stays redirected to relays the rules do not match, and
// the calls that run are told.
func TestRedirectionCannotBeRestored(t *testing.T) {
	failed := errors.New("the packet filter said no")
	broken := errors.New("the packet filter is gone")
	merged := redirect.Ports{TCP: 1080, UDP: 1081, DNS: 5300}

	t.Run("when a call joins", func(t *testing.T) {
		machine := newFakeMachine()
		_, running, err := machine.join(Options{}, testStream, testDNS)
		if err != nil {
			t.Fatalf("the first call failed to join: %v", err)
		}
		rules := machine.rulesCreated(t, 1)

		rules.failNext(failed, broken)
		if _, _, err := machine.join(Options{}, testPacket, testDNS); !errors.Is(err, failed) {
			t.Fatalf("join = %v, want the error of the rules", err)
		}
		rules.expect(t, 1, testStream, merged, testStream)
		select {
		case err := <-running.lost:
			if !errors.Is(err, broken) {
				t.Fatalf("the call that runs was told %v, want the error of the rules", err)
			}
			t.Logf("lost: %v", err)
		default:
			t.Fatal("the call that runs was not told that the rules are gone")
		}

		// The call has nothing left to take out of the rules.
		if removed, err := machine.leave(running); removed || err != nil {
			t.Fatalf("leave = %v, %v, want nothing to happen", removed, err)
		}
		rules.expect(t, 1, testStream, merged, testStream)

		if _, _, err := machine.join(Options{}, testStream, testDNS); err != nil {
			t.Fatalf("a call after the rules were removed failed to join: %v", err)
		}
		machine.rulesCreated(t, 2).expect(t, 0, testStream)
	})

	for _, closeErr := range []error{nil, errors.New("the rules are stuck")} {
		name := "when a call leaves"
		if closeErr != nil {
			name += " and the rules are stuck"
		}
		t.Run(name, func(t *testing.T) {
			machine := newFakeMachine()
			_, first, err := machine.join(Options{}, testStream, testDNS)
			if err != nil {
				t.Fatalf("the first call failed to join: %v", err)
			}
			_, second, err := machine.join(Options{}, testPacket, testDNS)
			if err != nil {
				t.Fatalf("the second call failed to join: %v", err)
			}
			rules := machine.rulesCreated(t, 1)
			rules.closeErr = closeErr

			rules.failNext(failed)
			removed, err := machine.leave(first)
			if !removed || !errors.Is(err, closeErr) || (closeErr == nil) != (err == nil) {
				t.Fatalf("leave = %v, %v, want the rules to be removed with %v", removed, err, closeErr)
			}
			rules.expect(t, 1, testStream, merged, redirect.Ports{UDP: 1081})
			select {
			case err := <-second.lost:
				if !errors.Is(err, failed) || (closeErr != nil && !errors.Is(err, closeErr)) {
					t.Fatalf("the call that runs was told %v, want the errors of the rules", err)
				}
				t.Logf("lost: %v", err)
			default:
				t.Fatal("the call that runs was not told that the rules are gone")
			}
			if removed, err := machine.leave(second); removed || err != nil {
				t.Fatalf("leave = %v, %v, want nothing to happen", removed, err)
			}
			rules.expect(t, 1, testStream, merged, redirect.Ports{UDP: 1081})
		})
	}
}

// TestRedirectionConcurrent has calls come and go at the same time, the way
// the two halves of a server start and stop, every set of rules that was
// created has to be removed exactly once.
func TestRedirectionConcurrent(t *testing.T) {
	machine := newFakeMachine()

	var wg sync.WaitGroup
	for _, ports := range []redirect.Ports{testStream, testPacket} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				_, joined, err := machine.join(Options{}, ports, testDNS)
				if err != nil {
					t.Errorf("join: %v", err)
					return
				}
				if _, err := machine.leave(joined); err != nil {
					t.Errorf("leave: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	machine.redirection.mut.Lock()
	defer machine.redirection.mut.Unlock()
	if machine.rules != nil || len(machine.members) != 0 {
		t.Fatalf("the redirection is still in use by %d calls", len(machine.members))
	}
	for i, rules := range machine.created {
		if rules.closed != 1 {
			t.Errorf("the rules #%d were removed %d times, want once", i, rules.closed)
		}
	}
}
