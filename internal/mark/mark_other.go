//go:build !linux && !darwin

package mark

import "syscall"

// Control does nothing on this platform, which has no mark: Windows tells the traffic by its port alone.
func (m Mark) Control(network, address string, c syscall.RawConn) error {
	return nil
}

// checkValue reports why value is no mark, the value is not used on this platform.
func checkValue(value uint32) error {
	return nil
}
