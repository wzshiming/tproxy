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
// to the proxy.
func (w *Redirector) Redirect(ports spec.Ports) error {
	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()

	handle, bypass, err := w.open(ports)
	if err != nil {
		return err
	}

	session := &divertSession{
		handle:   handle,
		snetPort: uint16(ports.TCP),
		udpPort:  uint16(ports.UDP),
		dnsPort:  uint16(ports.DNS),
		bypass:   bypass,
	}
	session.wg.Add(1)
	go session.serve()
	w.session = session
	return nil
}

// open opens the handle that captures the traffic the reflection loop has to
// see. The networks that are never redirected are left out by the filter of
// the handle, their traffic never leaves the kernel then. The driver only
// takes a filter of a limited size though, and a long list of networks does
// not fit into it. The handle is opened without them then and the networks are
// returned, the loop has to let their traffic through itself.
func (w *Redirector) open(ports spec.Ports) (windivert.Handle, []cidr.Range, error) {
	bypass, err := cidr.Merge(w.bypassCidrs)
	if err != nil {
		return windivert.InvalidHandle, nil, err
	}
	handle, err := windivert.Open(w.filter(ports, bypass))
	if err == nil || len(bypass) == 0 {
		return handle, nil, err
	}

	// Whatever the reason was, the filter without the networks fails for it
	// as well when the networks were not the problem.
	handle, retryErr := windivert.Open(w.filter(ports, nil))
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
	return nil
}

func (w *Redirector) stop() {
	if w.session == nil {
		return
	}
	w.session.close()
	w.session = nil
	redirected.reset()
}
