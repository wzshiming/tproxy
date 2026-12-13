package mark

import (
	"fmt"
	"strings"
	"syscall"
)

// Control sets the Value of m in the type of service byte of the IP header of the packets of the socket, the pf rules match it to let the traffic pass.
func (m Mark) Control(network, address string, c syscall.RawConn) error {
	level, name := syscall.IPPROTO_IP, syscall.IP_TOS
	if strings.HasSuffix(network, "6") {
		level, name = syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS
	}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), level, name, int(m.OrDefault().Value))
	}); cerr != nil {
		return cerr
	}
	return err
}

// checkValue reports why value is no mark: it is a byte of the IP header.
func checkValue(value uint32) error {
	if value > 0xff {
		return fmt.Errorf("the mark 0x%x is no type of service byte, from 1 to 0xff", value)
	}
	return nil
}
