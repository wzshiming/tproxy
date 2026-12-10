//go:build !windows

package redirect

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// ListenAddr is the address the transparent proxy has to listen on for the redirected traffic to reach it, the packet filter of the system sends the traffic to the loopback interface.
const ListenAddr = "127.0.0.1:0"

// loopback is the address the packet filter sends the traffic of a family to.
func loopback(family Family) net.IP {
	if family == IPv6 {
		return net.IPv6loopback
	}
	return net.IPv4(127, 0, 0, 1)
}

// CheckListenAddr reports whether the redirected traffic of family reaches a proxy that listens on addr. The packet filter sends it to the loopback address of the family, 127.0.0.1 or ::1, a proxy that is bound to another address of the machine would never see it and every connection of the machine would be refused.
func CheckListenAddr(family Family, addr net.Addr) error {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("the transparent proxy cannot listen on %s", addr)
	}
	if len(tcp.IP) == 0 || tcp.IP.IsUnspecified() || tcp.IP.Equal(loopback(family)) {
		return nil
	}
	return fmt.Errorf("the transparent proxy has to listen on %s or on every address, the %s traffic is redirected to %s and would not reach %s", loopback(family), family, loopback(family), addr)
}

// CheckPacketAddr reports whether the redirected datagrams of family reach a relay whose socket is bound to addr, and whether its answers find their way back. The packet filter sends the datagrams to the loopback address of the family and only takes the answers that come from there for answers. A socket on every address would receive the datagrams, but what it sends leaves from another address of the machine and the client would not know it for an answer.
func CheckPacketAddr(family Family, addr net.Addr) error {
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return fmt.Errorf("the UDP relay cannot use a socket on %s", addr)
	}
	if udp.IP.Equal(loopback(family)) {
		return nil
	}
	return fmt.Errorf("the socket of the %s UDP relay has to be bound to %s, the datagrams are redirected there and would not be answered from %s", family, loopback(family), addr)
}

// CheckPrivileges reports whether the process may change the rules of the system.
func CheckPrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("changing the network rules needs root privileges, run it with sudo")
	}
	return nil
}
