package pf

import (
	"os"
	"sync"
	"syscall"
	"time"
)

// routeSettle is how long the routes have to be quiet after a change before they are looked at: a move to another network changes many of them, one after the other.
const routeSettle = time.Second

// watchRoutes calls changed once the routes of the machine, its interfaces or their addresses settle after a change, until stop is called; a call may still come while stop returns. The routing socket tells every change, of any process.
func watchRoutes(changed func()) (stop func(), err error) {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	syscall.CloseOnExec(fd)
	// A socket that does not block is read through the poller of the runtime, which Close interrupts.
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("setnonblock", err)
	}
	sock := os.NewFile(uintptr(fd), "route")

	kick := make(chan struct{}, 1)
	go func() {
		defer close(kick)
		buf := make([]byte, 2048)
		for {
			n, err := sock.Read(buf)
			if err != nil {
				return
			}
			if n >= 4 && routeChange(buf[3]) {
				select {
				case kick <- struct{}{}:
				default:
				}
			}
		}
	}()
	go func() {
		for range kick {
			timer := time.NewTimer(routeSettle)
		settling:
			for {
				select {
				case _, ok := <-kick:
					if !ok {
						timer.Stop()
						return
					}
					timer.Reset(routeSettle)
				case <-timer.C:
					break settling
				}
			}
			changed()
		}
	}()
	return sync.OnceFunc(func() { sock.Close() }), nil
}

// routeChange reports whether a message of the routing socket, of the type of its header, may change the addresses of the interfaces.
func routeChange(typ byte) bool {
	switch typ {
	case syscall.RTM_ADD, syscall.RTM_DELETE, syscall.RTM_CHANGE, syscall.RTM_IFINFO, syscall.RTM_NEWADDR, syscall.RTM_DELADDR:
		return true
	}
	return false
}
