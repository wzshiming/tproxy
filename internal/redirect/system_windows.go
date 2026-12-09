package redirect

import (
	"fmt"
	"net"

	"github.com/wzshiming/tproxy/internal/windivert"
)

// ListenAddr is the address the transparent proxy has to listen on for the
// redirected traffic to reach it. A redirected connection keeps the address of
// the machine, not the loopback address, so the loopback interface alone is
// not enough. Only the connections that were redirected can be served, the
// others have no original destination, see OriginalDestination.
const ListenAddr = "0.0.0.0:0"

// CheckListenAddr reports whether the redirected traffic reaches a proxy that
// listens on addr. A reflected packet arrives on the address of the machine it
// was about to leave from, a proxy on the loopback interface would never see
// it.
func CheckListenAddr(addr net.Addr) error {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("the transparent proxy cannot listen on %s", addr)
	}
	if tcp.IP.IsLoopback() {
		return fmt.Errorf("the transparent proxy cannot listen on the loopback address %s, the traffic is redirected to the address of the machine", addr)
	}
	return nil
}

// CheckPacketAddr reports whether the redirected datagrams reach a relay whose
// socket is bound to addr. A reflected datagram arrives on the address of the
// machine it was about to leave from, a socket on the loopback interface would
// never see it.
func CheckPacketAddr(addr net.Addr) error {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return fmt.Errorf("the UDP relay cannot use a socket on %s", addr)
	}
	if udp.IP.IsLoopback() {
		return fmt.Errorf("the socket of the UDP relay cannot be bound to the loopback address %s, the datagrams are redirected to the address of the machine", addr)
	}
	return nil
}

// CheckPrivileges reports whether the process may change the rules of the
// system, redirecting the traffic needs Administrator privileges and the
// WinDivert driver, which is installed on demand by the first handle.
func CheckPrivileges() error {
	// The filter matches nothing, so the traffic of the machine is left alone.
	handle, err := windivert.Open("false")
	if err != nil {
		return err
	}
	return windivert.Close(handle)
}
