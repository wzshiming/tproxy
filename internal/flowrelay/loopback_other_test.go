//go:build !windows

package flowrelay

import "syscall"

var ttAddrInUseErrors = []error{syscall.EADDRINUSE}
