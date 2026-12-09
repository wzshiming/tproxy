package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/iptables"
)

// BackendName is the mechanism that redirects the traffic, the rules are
// managed with iptables(8) on Linux.
const BackendName = "iptables"

// errPacket is why a UDP relay cannot be served, whatever its socket is, nil
// says that the backend redirects the UDP traffic.
var errPacket = iptables.ErrPacket

func newBackend(bypassRoutes []string, bypassPorts []int) (Redirector, error) {
	return iptables.New(bypassRoutes, bypassPorts)
}
