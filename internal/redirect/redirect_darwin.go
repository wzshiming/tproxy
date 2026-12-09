package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/pf"
)

// BackendName is the mechanism that redirects the traffic, the rules are
// managed with the pf(4) packet filter on macOS.
const BackendName = "pf"

// errPacket is why a UDP relay cannot be served, whatever its socket is, nil
// says that the backend redirects the UDP traffic.
var errPacket error

func newBackend(bypassRoutes []string, bypassPorts []int) (Redirector, error) {
	return pf.New(bypassRoutes, bypassPorts)
}
