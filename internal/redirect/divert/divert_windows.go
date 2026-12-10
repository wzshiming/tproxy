package divert

import (
	"sync"

	"github.com/wzshiming/tproxy/internal/cidr"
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
	mut         sync.Mutex
	bypassCidrs []string
	bypassPorts []int
	session     *divertSession
	// ipv6 reflects the IPv6 traffic, the IPv4 traffic otherwise.
	ipv6 bool
}

// New returns the redirector of the traffic of a family, the WinDivert handle is only opened by Redirect.
func New(family spec.Family, bypassRoutes []string, bypassPorts []int) (*Redirector, error) {
	return &Redirector{bypassCidrs: bypassRoutes, bypassPorts: bypassPorts, ipv6: family == spec.IPv6}, nil
}

// Redirect starts the reflection loop that sends the traffic of the machine to the proxy. A loop that is running is replaced, the flows it redirected stay in the table and go on with the new one.
//
// The new loop starts before the old one stops, on a handle right below it. A moment without a loop would let the packets of the open flows leave for the destination itself, which answers a connection it never saw with a reset. The two loops do not get in the way of each other: a packet the old one reflects is injected into the inbound path, where the new one captures nothing it would change, and a packet the old one lets through comes by the new one, which decides the same with the table they share.
//
// When the new loop cannot be started, the one that runs keeps running.
func (w *Redirector) Redirect(ports spec.Ports) error {
	w.mut.Lock()
	defer w.mut.Unlock()

	priority := defaultPriority
	if w.session != nil {
		if w.session.priority > lowestPriority {
			priority = w.session.priority - 1
		} else {
			// No handle fits below the loop that runs, it has to stop first.
			w.stop()
		}
	}

	handle, bypass, err := w.open(ports, priority)
	if err != nil {
		if w.session == nil {
			// Nothing is reflected, the flows that were are over.
			redirected.forget(w.ipv6)
		}
		return err
	}

	session := &divertSession{
		handle:   handle,
		priority: priority,
		snetPort: uint16(ports.TCP),
		udpPort:  uint16(ports.UDP),
		dnsPort:  uint16(ports.DNS),
		bypass:   bypass,
		ipv6:     w.ipv6,
	}
	session.wg.Add(1)
	go session.serve()

	replaced := w.session
	w.session = session
	if replaced != nil {
		replaced.close()
	}
	return nil
}

// open opens the handle that captures the traffic the reflection loop has to see. The networks that are never redirected are left out by the filter of the handle, their traffic never leaves the kernel then. The driver only takes a filter of a limited size though, and a long list of networks does not fit into it. The handle is opened without them then and the networks are returned, the loop has to let their traffic through itself.
func (w *Redirector) open(ports spec.Ports, priority int16) (*windivert.Handle, bypassRanges, error) {
	var bypass bypassRanges
	var err error
	if w.ipv6 {
		bypass.v6, err = cidr.Merge6(w.bypassCidrs)
	} else {
		bypass.v4, err = cidr.Merge(w.bypassCidrs)
	}
	if err != nil {
		return nil, bypassRanges{}, err
	}
	handle, err := openHandle(w.filter(ports, bypass), priority)
	if err == nil || bypass.empty() {
		return handle, bypassRanges{}, err
	}

	// Whatever the reason was, the filter without the networks fails for it as well when the networks were not the problem.
	handle, retryErr := openHandle(w.filter(ports, bypassRanges{}), priority)
	if retryErr != nil {
		return nil, bypassRanges{}, err
	}
	return handle, bypass, nil
}

// bypassRanges are the networks of the family of a Redirector that are never redirected, merged into ranges.
type bypassRanges struct {
	v4 []cidr.Range
	v6 []cidr.Range6
}

func (b bypassRanges) empty() bool {
	return len(b.v4) == 0 && len(b.v6) == 0
}

// Close stops the reflection, the traffic flows on its normal path again.
func (w *Redirector) Close() error {
	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()
	redirected.forget(w.ipv6)
	return nil
}

// stop ends the reflection loop, the table of the flows it redirected is left to the caller.
func (w *Redirector) stop() {
	if w.session == nil {
		return
	}
	w.session.close()
	w.session = nil
}
