package capture

import (
	"fmt"
	"net"
	"strconv"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// NewLocalPacketConn returns the LocalPacketConn of a UDP socket bound to every address of its family: the system tells the address each datagram was received at in a control message of its own, IP_PKTINFO or IPV6_PKTINFO, and takes the address an answer leaves from in one as well. It fails where the system tells neither.
func NewLocalPacketConn(pc *net.UDPConn) (LocalPacketConn, error) {
	addr, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, fmt.Errorf("the socket is bound to the %T %s, want a UDP address", pc.LocalAddr(), pc.LocalAddr())
	}
	if addr.IP.To4() != nil {
		c := ipv4.NewPacketConn(pc)
		if err := c.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); err != nil {
			return nil, fmt.Errorf("the socket on %s cannot tell the address a datagram was received at: %w", addr, err)
		}
		return &localConn4{UDPConn: pc, c: c, port: addr.Port}, nil
	}
	c := ipv6.NewPacketConn(pc)
	if err := c.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true); err != nil {
		return nil, fmt.Errorf("the socket on %s cannot tell the address a datagram was received at: %w", addr, err)
	}
	return &localConn6{UDPConn: pc, c: c, port: addr.Port}, nil
}

// localConn4 is the LocalPacketConn of an IPv4 socket.
type localConn4 struct {
	*net.UDPConn
	c    *ipv4.PacketConn
	port int
}

func (l *localConn4) ReadFromLocal(b []byte) (int, *net.UDPAddr, *net.UDPAddr, error) {
	n, cm, from, err := l.c.ReadFrom(b)
	if err != nil {
		return n, nil, nil, err
	}
	remote, ok := from.(*net.UDPAddr)
	if !ok {
		return n, nil, nil, fmt.Errorf("a datagram was received from the %T %s, want a UDP address", from, from)
	}
	if cm == nil || cm.Dst == nil {
		return n, nil, nil, fmt.Errorf("the system did not tell the address the datagram from %s was received at", remote)
	}
	return n, remote, &net.UDPAddr{IP: cm.Dst, Port: l.port}, nil
}

// WriteFromLocal sends b from the address of local alone: the system routes the datagram to remote as it would any other.
func (l *localConn4) WriteFromLocal(b []byte, local, remote *net.UDPAddr) (int, error) {
	return l.c.WriteTo(b, &ipv4.ControlMessage{Src: local.IP}, remote)
}

// localConn6 is the LocalPacketConn of an IPv6 socket.
type localConn6 struct {
	*net.UDPConn
	c    *ipv6.PacketConn
	port int
}

// ReadFromLocal returns the address a datagram was received at with the index of its interface for a zone, when that address is link-local: an answer leaves from it through that interface alone.
func (l *localConn6) ReadFromLocal(b []byte) (int, *net.UDPAddr, *net.UDPAddr, error) {
	n, cm, from, err := l.c.ReadFrom(b)
	if err != nil {
		return n, nil, nil, err
	}
	remote, ok := from.(*net.UDPAddr)
	if !ok {
		return n, nil, nil, fmt.Errorf("a datagram was received from the %T %s, want a UDP address", from, from)
	}
	if cm == nil || cm.Dst == nil {
		return n, nil, nil, fmt.Errorf("the system did not tell the address the datagram from %s was received at", remote)
	}
	local := &net.UDPAddr{IP: cm.Dst, Port: l.port}
	if cm.Dst.IsLinkLocalUnicast() && cm.IfIndex != 0 {
		local.Zone = strconv.Itoa(cm.IfIndex)
	}
	return n, remote, local, nil
}

func (l *localConn6) WriteFromLocal(b []byte, local, remote *net.UDPAddr) (int, error) {
	cm := &ipv6.ControlMessage{Src: local.IP}
	if local.Zone != "" {
		cm.IfIndex, _ = strconv.Atoi(local.Zone)
	}
	return l.c.WriteTo(b, cm, remote)
}
