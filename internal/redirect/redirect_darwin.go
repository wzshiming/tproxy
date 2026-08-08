package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/pf"
)

// The rules are managed with the pf(4) packet filter on macOS.
var backends = []backend{
	{"pf", func(bypassRoutes []string, bypassPorts []int) (redirector, error) {
		return pf.New(bypassRoutes, bypassPorts)
	}},
}
