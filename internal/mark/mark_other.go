//go:build !linux && !darwin && !windows

package mark

import "syscall"

// Control does nothing on this platform.
func Control(network, address string, c syscall.RawConn) error {
	return nil
}
