package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/divert"
)

// DefaultBackend is the backend of the platform, the traffic is
// reflected with the WinDivert library on Windows.
const DefaultBackend = "windivert"

func init() {
	Register(DefaultBackend, func(bypassRoutes []string, bypassPorts []int) (Redirector, error) {
		return divert.New(bypassRoutes, bypassPorts)
	})
}
