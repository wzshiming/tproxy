package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/divert"
)

// The traffic is reflected with the WinDivert library on Windows.
var backends = []backend{
	{"windivert", func(bypassRoutes []string, bypassPorts []int) (redirector, error) {
		return divert.New(bypassRoutes, bypassPorts)
	}},
}
