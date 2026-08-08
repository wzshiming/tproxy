package redirect

import (
	"sync"

	"github.com/wzshiming/tproxy/internal/windivert"
)

// winDivert redirects the traffic with WinDivert.
//
// Windows has no packet filter that can translate addresses, so the packets
// are reflected instead: the source and the destination of an outgoing packet
// are swapped and the packet is injected back into the inbound path of the
// machine, where the proxy picks it up. The reflection keeps the address of
// the original destination as the source of the connection, only the port has
// to be looked up again, see originalDestination.
//
// Nothing is written to the configuration of the system, closing the handle
// puts the traffic back on its normal path.
type winDivert struct {
	mut         sync.Mutex
	bypassCidrs []string
	session     *divertSession
}

func newRedirector(bypassRoutes []string) (Redirector, error) {
	return &winDivert{bypassCidrs: bypassRoutes}, nil
}

func (w *winDivert) Redirect(snetPort int, dnsPort int, dnsHost string) error {
	if err := checkRedirect(snetPort, dnsPort, dnsHost); err != nil {
		return err
	}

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

func (w *winDivert) Close() error {
	w.mut.Lock()
	defer w.mut.Unlock()

	w.stop()
	return nil
}

func (w *winDivert) stop() {
	if w.session == nil {
		return
	}
	w.session.close()
	w.session = nil
	redirected.reset()
}
