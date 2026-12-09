package divert

import (
	"sync"

	"github.com/wzshiming/tproxy/internal/cidr"
	"github.com/wzshiming/tproxy/internal/redirect/spec"
	"github.com/wzshiming/tproxy/internal/windivert"
)

// Redirector redirects the traffic with WinDivert.
//
// Windows has no packet filter that can translate addresses, so the packets
// are reflected instead: the source and the destination of an outgoing packet
// are swapped and the packet is injected back into the inbound path of the
// machine, where the proxy picks it up. The reflection keeps the address of
// the original destination as the source of the connection, only the port has
// to be looked up again, see OriginalDestination.
//
// Only the flows the clients of this machine open are reflected. What the
// machine answers to the connections and the datagrams of another machine is
// left alone, and so are the connections that were open before the redirection
// started, see flowTable.
//
// Nothing is written to the configuration of the system, closing the handle
// puts the traffic back on its normal path.
type Redirector struct {
	mut         sync.Mutex
	bypassCidrs []string
	bypassPorts []int
	session     *divertSession
}

// New returns the redirector, the WinDivert handle is only opened by Redirect.
func New(bypassRoutes []string, bypassPorts []int) (*Redirector, error) {
	return &Redirector{bypassCidrs: bypassRoutes, bypassPorts: bypassPorts}, nil
}

// Redirect starts the reflection loop that sends the traffic of the machine
// to the proxy. A loop that is running is replaced, the flows it redirected
// stay in the table and go on with the new one.
//
// The new loop starts before the old one stops, on a handle right below it. A
// moment without a loop would let the packets of the open flows leave for the
// destination itself, which answers a connection it never saw with a reset.
// The two loops do not get in the way of each other: a packet the old one
// reflects is injected into the inbound path, where the new one captures
// nothing it would change, and a packet the old one lets through comes by the
// new one, which decides the same with the table they share.
//
// When the new loop cannot be started, the one that runs keeps running.
func (w *Redirector) Redirect(ports spec.Ports) error {
	w.mut.Lock()
	defer w.mut.Unlock()

	priority := windivert.DefaultPriority
	if w.session != nil {
		if w.session.priority > windivert.LowestPriority {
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
			redirected.reset()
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

// open opens the handle that captures the traffic the reflection loop has to
// see. The networks that are never redirected are left out by the filter of
// the handle, their traffic never leaves the kernel then. The driver only
// takes a filter of a limited size though, and a long list of networks does
// not fit into it. The handle is opened without them then and the networks are
// returned, the loop has to let their traffic through itself.
func (w *Redirector) open(ports spec.Ports, priority int16) (windivert.Handle, []cidr.Range, error) {
	bypass, err := cidr.Merge(w.bypassCidrs)
	if err != nil {
		return windivert.InvalidHandle, nil, err
	}
	handle, err := windivert.OpenAt(w.filter(ports, bypass), priority)
	if err == nil || len(bypass) == 0 {
		return handle, nil, err
	}

	// Whatever the reason was, the filter without the networks fails for it
	// as well when the networks were not the problem.
	handle, retryErr := windivert.OpenAt(w.filter(ports, nil), priority)
	if retryErr != nil {
		return windivert.InvalidHandle, nil, err
	}
	return handle, bypass, nil
}

// Close stops the reflection, the traffic flows on its normal path again.
func (w *Redirector) Close() error {
	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()
	redirected.reset()
	return nil
}

// stop ends the reflection loop, the table of the flows it redirected is left
// to the caller.
func (w *Redirector) stop() {
	if w.session == nil {
		return
	}
	w.session.close()
	w.session = nil
}
