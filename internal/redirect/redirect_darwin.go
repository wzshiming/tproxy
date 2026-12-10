package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/pf"
)

// DefaultBackend is the backend of the platform, the rules are managed with the pf(4) packet filter on macOS.
const DefaultBackend = "pf"

func init() {
	Register(DefaultBackend, func(family Family, bypassRoutes []string, bypassPorts []int) (Redirector, error) {
		return pf.New(family, bypassRoutes, bypassPorts)
	})
}
