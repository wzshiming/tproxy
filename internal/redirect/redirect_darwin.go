package redirect

import (
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/pf"
)

// DefaultBackend is the backend of the platform, the rules are managed with the pf(4) packet filter on macOS.
const DefaultBackend = "pf"

func init() {
	Register(DefaultBackend, func(family Family, m mark.Mark, gateway bool) (Mechanism, error) {
		if gateway {
			return nil, errNoGateway(DefaultBackend)
		}
		return pf.New(family, m)
	})
}
