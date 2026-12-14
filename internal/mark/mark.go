package mark

import (
	"fmt"
	"net"
	"sync/atomic"

	"github.com/wzshiming/netflow/netset"
)

// Mark is how the traffic of the proxy is told apart from the traffic of its clients. The sockets of the proxy and the redirection rules have to use the same one.
// A zero field is the one of Default.
type Mark struct {
	// Value is the mark of the sockets: their SO_MARK on Linux, and the type of service byte, or the traffic class of IPv6, of their packets on macOS, from 1 to 255 there. Windows has none.
	Value uint32
	// Ports are the local ports the sockets are bound to on macOS and Windows, which have no mark the redirection matches for all the traffic.
	// They have to be below the ports the system hands out on its own, 49152 and above on both, so they never hold the port of a client.
	Ports netset.PortRange
}

// ephemeralPorts is the first of the ports macOS and Windows hand out on their own.
const ephemeralPorts = 49152

// Default is the Mark of the zero Mark.
var Default = Mark{Value: 0x2e, Ports: netset.PortRange{First: 40000, Last: 44999}}

// OrDefault returns m with its zero fields those of Default.
func (m Mark) OrDefault() Mark {
	if m.Value == 0 {
		m.Value = Default.Value
	}
	if m.Ports == (netset.PortRange{}) {
		m.Ports = Default.Ports
	}
	return m
}

// Check reports why m cannot tell the traffic apart on this platform.
func (m Mark) Check() error {
	m = m.OrDefault()
	if !m.Ports.IsValid() || m.Ports.First == 0 || m.Ports.Last >= ephemeralPorts {
		return fmt.Errorf("the reserved ports %d..%d are no range of ports from 1 to %d", m.Ports.First, m.Ports.Last, ephemeralPorts-1)
	}
	return checkValue(m.Value)
}

var portSeq atomic.Uint32

// LocalAddr returns the next local address of the reserved ports of m, a network without ports needs no address of its own.
func (m Mark) LocalAddr(network string) net.Addr {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return &net.TCPAddr{Port: m.nextPort()}
	case "udp", "udp4", "udp6":
		return &net.UDPAddr{Port: m.nextPort()}
	}
	return nil
}

func (m Mark) nextPort() int {
	ports := m.OrDefault().Ports
	size := uint32(ports.Last) - uint32(ports.First) + 1
	return int(ports.First) + int(portSeq.Add(1)%size)
}
