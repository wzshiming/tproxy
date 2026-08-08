package redirect

import (
	"github.com/wzshiming/tproxy/internal/redirect/iptables"
)

// The rules are managed with iptables(8) on Linux.
var backends = []backend{
	{"iptables", func(bypassRoutes []string, bypassPorts []int) (redirector, error) {
		return iptables.New(bypassRoutes, bypassPorts)
	}},
}
