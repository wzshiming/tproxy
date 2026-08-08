package mark

import (
	"net"
	"sync/atomic"
)

const (
	// ReservedPortLow and ReservedPortHigh bound the local ports the proxy
	// binds its own connections to. Windows has no mark that could be set on a
	// socket, so the port is what tells the traffic of the proxy apart from the
	// traffic of a client. The range is below the ports Windows hands out on
	// its own, 49152 and above, so it never holds the port of a client.
	ReservedPortLow  = 40000
	ReservedPortHigh = 44999
)

var portSeq atomic.Uint32

// LocalAddr returns the next local address of the reserved range, a network
// without ports needs no address of its own.
func LocalAddr(network string) net.Addr {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return &net.TCPAddr{Port: nextPort()}
	case "udp", "udp4", "udp6":
		return &net.UDPAddr{Port: nextPort()}
	}
	return nil
}

func nextPort() int {
	const size = ReservedPortHigh - ReservedPortLow + 1
	return ReservedPortLow + int(portSeq.Add(1)%size)
}
