package redirect

import (
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/divert"
)

// DefaultBackend is the backend of the platform, the traffic is reflected with the WinDivert library on Windows.
const DefaultBackend = "windivert"

func init() {
	Register(DefaultBackend, func(family Family, m mark.Mark) (Redirector, error) {
		return divert.New(family, m)
	})
}
