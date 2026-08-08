package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/divert"
)

// BackendName is the mechanism that redirects the traffic, it is reflected
// with the WinDivert library on Windows.
const BackendName = "windivert"

func newBackend(bypassRoutes []string, bypassPorts []int) (Redirector, error) {
	return divert.New(bypassRoutes, bypassPorts)
}
