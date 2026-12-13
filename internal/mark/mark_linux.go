package mark

import "syscall"

// Control sets the Value of m as the SO_MARK of the socket, the iptables rules match it to let the traffic pass.
func (m Mark) Control(network, address string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(m.OrDefault().Value))
	}); cerr != nil {
		return cerr
	}
	return err
}

// checkValue reports why value is no mark, every value is one on Linux.
func checkValue(value uint32) error {
	return nil
}
