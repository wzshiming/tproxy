package netfilter

import "net/netip"

// SetLocalAddrs makes f take the addresses of the machine from addrs, see Flows.Gateway.
func SetLocalAddrs(f *Flows, addrs func() []netip.Addr) {
	f.localAddrs = addrs
}
