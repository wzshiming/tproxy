//go:build windows

package flowrelay

import (
	"errors"
	"syscall"
)

// wsaeAddrInUse is WSAEADDRINUSE, package syscall does not define it.
const wsaeAddrInUse = syscall.Errno(10048)

// addrInUse reports a connect that failed because its port is taken.
func addrInUse(err error) bool {
	return errors.Is(err, wsaeAddrInUse)
}
