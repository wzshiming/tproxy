package divert

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/windivert"
)

// Redirector redirects the traffic with WinDivert.
//
// Windows has no packet filter that can translate addresses, so the packets are reflected instead: the source and the destination of an outgoing packet are swapped and the packet is injected back into the inbound path of the machine, where the proxy picks it up. The reflection keeps the address of the original destination as the source of the connection, only the port has to be looked up again, see OriginalDestination.
//
// Only the flows the clients of this machine open are reflected. What the machine answers to the connections and the datagrams of another machine is left alone, and so are the connections that were open before the redirection started, see flowTable.
//
// Nothing is written to the configuration of the system, closing the handle puts the traffic back on its normal path.
type Redirector struct {
	mut     sync.Mutex
	session *divertSession
	// draining are the loops session replaced that reflect the flows the rules of session do not redirect, until they are over, see Redirect. They run above session.
	draining []*divertSession
	// drainCheck checks again whether the draining loops are needed, nil when none is waiting.
	drainCheck *time.Timer
	// latest are the rules of session, those the draining loops leave to it.
	latest atomic.Pointer[ruleSet]
	// ipv6 reflects the IPv6 traffic, the IPv4 traffic otherwise.
	ipv6 bool
	// mark holds the reserved ports of the sockets of the proxy, whose traffic is never reflected.
	mark mark.Mark
}

// New returns the redirector of the traffic of a family, the WinDivert handle is only opened by Redirect.
func New(family spec.Family, m mark.Mark) (*Redirector, error) {
	return &Redirector{ipv6: family == spec.IPv6, mark: m}, nil
}

// Redirect starts the reflection loop that sends the traffic of the machine to the proxy. A loop that is running is replaced, the flows it redirected stay in the table and go on with the new one.
//
// The new loop only sees the packets of the new rules, its filter tells. A flow that was redirected goes on all the same when the new rules do not redirect it: the loop that redirected it keeps running above the new one, draining, and reflects the packets of such flows, to the relay they were redirected to, until no such flow is left, see divertSession.draining. A UDP flow whose relay is gone, its socket closed, is over though: its next datagram goes by the new rules.
//
// The new loop starts before the old one stops, on a handle right below it. A moment without a loop would let the packets of the open flows leave for the destination itself, which answers a connection it never saw with a reset. The two loops do not get in the way of each other: a packet the old one reflects is injected into the inbound path, where the new one captures nothing it would change, and a packet the old one lets through comes by the new one, which decides the same with the table they share.
//
// When the new loop cannot be started, the one that runs keeps running.
func (w *Redirector) Redirect(rules spec.Rules) error {
	w.mut.Lock()
	defer w.mut.Unlock()

	priority := defaultPriority
	if w.session != nil {
		if w.session.priority > lowestPriority {
			priority = w.session.priority - 1
		} else {
			// No handle fits below the loop that runs, it has to stop first, and the loops that drain with it: the flows they reflect are cut off.
			w.stop()
		}
	}

	set := newRuleSet(rules)
	handle, err := w.open(set, priority)
	if err != nil {
		if w.session == nil {
			// Nothing is reflected, the flows that were are over.
			redirected.forget(w.ipv6)
		}
		return err
	}

	w.latest.Store(&set)
	session := &divertSession{
		handle:   handle,
		priority: priority,
		rules:    set,
		ipv6:     w.ipv6,
		latest:   &w.latest,
	}
	session.wg.Add(1)
	go session.serve()

	replaced := w.session
	w.session = session
	redirected.forgetRelays(w.ipv6, syscall.IPPROTO_UDP, func(relay uint16) bool { return set.rules.Relays(spec.UDP, relay) })
	if replaced != nil {
		replaced.draining.Store(true)
		w.draining = append(w.draining, replaced)
	}
	w.checkDraining()
	return nil
}

// open opens the handle that captures the traffic the reflection loop has to see. The destinations and the sources of the rules are told apart by the filter of the handle, the traffic it leaves alone never leaves the kernel then. The driver only takes a filter of a limited size though, and a long list of addresses does not fit into it. The handle is opened with a filter without them then, which captures more, and the loop lets through what the rules do not redirect, it always decides with all of them.
func (w *Redirector) open(rules ruleSet, priority int16) (*windivert.Handle, error) {
	handle, err := openHandle(filterOf(w.ipv6, w.mark, rules, true), priority)
	if err == nil || !rules.addresses() {
		return handle, err
	}

	// Whatever the reason was, the filter without the addresses fails for it as well when the addresses were not the problem.
	handle, retryErr := openHandle(filterOf(w.ipv6, w.mark, rules, false), priority)
	if retryErr != nil {
		return nil, err
	}
	return handle, nil
}

// Close stops the reflection, the traffic flows on its normal path again.
func (w *Redirector) Close() error {
	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()
	redirected.forget(w.ipv6)
	return nil
}

// stop ends the reflection loop and the loops that drain, the table of the flows they redirected is left to the caller.
func (w *Redirector) stop() {
	w.stopDraining()
	if w.session == nil {
		return
	}
	w.session.close()
	w.session = nil
}

// drainInterval is how often the draining loops look for a flow they still have to reflect.
const drainInterval = 5 * time.Second

// checkDraining stops the draining loops once no flow is going on that the rules of the loop that runs do not redirect, and checks again later otherwise. The caller holds the lock.
func (w *Redirector) checkDraining() {
	if len(w.draining) == 0 {
		return
	}
	latest := w.latest.Load()
	redirects := func(proto uint8, src netip.AddrPort, addr netip.Addr, port uint16) bool {
		network := networkOf(proto)
		return network != "" && latest.redirects(network, src.Addr(), src.Port(), addr, port)
	}
	if !redirected.kept(w.ipv6, redirects, time.Now()) {
		w.stopDraining()
		return
	}
	if w.drainCheck == nil {
		w.drainCheck = time.AfterFunc(drainInterval, func() {
			w.mut.Lock()
			defer w.mut.Unlock()
			w.drainCheck = nil
			w.checkDraining()
		})
	}
}

// stopDraining ends the loops that drain. The caller holds the lock.
func (w *Redirector) stopDraining() {
	if w.drainCheck != nil {
		w.drainCheck.Stop()
		w.drainCheck = nil
	}
	for _, s := range w.draining {
		s.close()
	}
	w.draining = nil
}
