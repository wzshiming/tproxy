package mark

import (
	"strings"
	"syscall"
)

// TOS is set on the packets of the proxy in the type of service byte of the IP
// header, the pf rules match it to let the traffic pass.
const TOS = 0x2e

// Control marks the traffic of the proxy itself.
func Control(network, address string, c syscall.RawConn) error {
	level, name := syscall.IPPROTO_IP, syscall.IP_TOS
	if strings.HasSuffix(network, "6") {
		level, name = syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS
	}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), level, name, TOS)
	}); cerr != nil {
		return cerr
	}
	return err
}
