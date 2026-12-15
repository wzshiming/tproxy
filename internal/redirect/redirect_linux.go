package redirect

import (
	"github.com/wzshiming/tproxy/internal/mark"
	"github.com/wzshiming/tproxy/internal/redirect/iptables"
	"github.com/wzshiming/tproxy/internal/redirect/nftables"
)

// DefaultBackend is the backend of the platform, the rules are managed with iptables(8) on Linux.
const DefaultBackend = "iptables"

func init() {
	Register(DefaultBackend, func(family Family, m mark.Mark, gateway bool) (Mechanism, error) {
		return iptables.New(family, m, gateway)
	})
	// The rules are managed with nft(8), in a table of their own.
	Register("nftables", func(family Family, m mark.Mark, gateway bool) (Mechanism, error) {
		return nftables.New(family, m, gateway)
	})
}
