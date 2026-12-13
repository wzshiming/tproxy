package redirect

import (
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/iptables"
)

// DefaultBackend is the backend of the platform, the rules are managed with iptables(8) on Linux.
const DefaultBackend = "iptables"

func init() {
	Register(DefaultBackend, func(family Family, m mark.Mark) (Redirector, error) {
		return iptables.New(family, m)
	})
}
