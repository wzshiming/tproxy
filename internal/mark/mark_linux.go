package mark

import "syscall"

// SocketMark is set on the sockets of the proxy with SO_MARK, the iptables
// rules match it to let the traffic pass.
const SocketMark = 0x2e

// Control marks the traffic of the proxy itself.
func Control(network, address string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, SocketMark)
	}); cerr != nil {
		return cerr
	}
	return err
}
