//go:build !windows

package redirect

import (
	"errors"
	"os"
)

// ListenAddr is the address the transparent proxy has to listen on for the
// redirected traffic to reach it, the packet filter of the system sends the
// traffic to the loopback interface.
const ListenAddr = "127.0.0.1:0"

// CheckPrivileges reports whether the process may change the rules of the
// system.
func CheckPrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("changing the network rules needs root privileges, run it with sudo")
	}
	return nil
}
