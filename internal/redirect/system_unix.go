//go:build !windows

package redirect

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// ListenAddr is the address the transparent proxy has to listen on for the
// redirected traffic to reach it, the packet filter of the system sends the
// traffic to the loopback interface.
const ListenAddr = "127.0.0.1:0"

// CheckListenAddr reports whether the redirected traffic reaches a proxy that
// listens on addr. The packet filter sends it to 127.0.0.1, a proxy that is
// bound to another address of the machine would never see it and every
// connection of the machine would be refused.
func CheckListenAddr(addr net.Addr) error {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("the transparent proxy cannot listen on %s", addr)
	}
	if len(tcp.IP) == 0 || tcp.IP.IsUnspecified() || tcp.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return nil
	}
	return fmt.Errorf("the transparent proxy has to listen on 127.0.0.1 or on every address, the traffic is redirected to 127.0.0.1 and would not reach %s", addr)
}

// CheckPrivileges reports whether the process may change the rules of the
// system.
func CheckPrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("changing the network rules needs root privileges, run it with sudo")
	}
	return nil
}
