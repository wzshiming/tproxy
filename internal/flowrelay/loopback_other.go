//go:build !windows

package flowrelay

import (
	"errors"
	"syscall"
)

// addrInUse reports a connect that failed because its port is taken.
func addrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
