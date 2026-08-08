package divert

import (
	"sync"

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
// Nothing is written to the configuration of the system, closing the handle
// puts the traffic back on its normal path.
type Redirector struct {
	mut         sync.Mutex
	bypassCidrs []string
	session     *divertSession
}

// New returns the redirector, the WinDivert handle is only opened by Redirect.
func New(bypassRoutes []string) (*Redirector, error) {
	return &Redirector{bypassCidrs: bypassRoutes}, nil
}

// Redirect starts the reflection loop that sends the traffic of the machine
// to the proxy.
func (w *Redirector) Redirect(snetPort int, dnsPort int, dnsHost string) error {
	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()

	filter, err := w.filter(snetPort, dnsPort, dnsHost)
	if err != nil {
		return err
	}
	handle, err := windivert.Open(filter)
	if err != nil {
		return err
	}

	session := &divertSession{
		handle:   handle,
		snetPort: uint16(snetPort),
		dnsPort:  uint16(dnsPort),
	}
	session.wg.Add(1)
	go session.serve()
	w.session = session
	return nil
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
