package iptables

import (
	"net"
	"net/netip"

	"github.com/wzshiming/tproxy/internal/redirect/netfilter"
)

// OriginalDestination implements the backend interface of the redirect package.
func (r *Redirector) OriginalDestination(conn *net.TCPConn) (net.Addr, error) {
	return netfilter.OriginalDestination(conn)
}

// PacketFlow implements the backend interface of the redirect package, see netfilter.Flows.PacketFlow.
func (r *Redirector) PacketFlow(local, remote *net.UDPAddr) (client, dst netip.AddrPort, err error) {
	return r.flows.PacketFlow(local, remote)
}
