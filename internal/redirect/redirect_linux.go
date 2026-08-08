package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/iptables"
)

// BackendName is the mechanism that redirects the traffic, the rules are
// managed with iptables(8) on Linux.
const BackendName = "iptables"

func newBackend(bypassRoutes []string, bypassPorts []int) (Redirector, error) {
	return iptables.New(bypassRoutes, bypassPorts)
}
