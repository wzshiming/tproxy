package redirect

import "github.com/wzshiming/tproxy/internal/windivert"

// ListenAddr is the address the transparent proxy has to listen on for the
// redirected traffic to reach it. A redirected connection keeps the address of
// the machine, not the loopback address, so the loopback interface alone is
// not enough. Only the connections that were redirected can be served, the
// others have no original destination, see OriginalDestination.
const ListenAddr = "0.0.0.0:0"

// CheckPrivileges reports whether the process may change the rules of the
// system, redirecting the traffic needs Administrator privileges and the
// WinDivert driver, which is installed on demand by the first handle.
func CheckPrivileges() error {
	// The filter matches nothing, so the traffic of the machine is left alone.
	handle, err := windivert.Open("false")
	if err != nil {
		return err
	}
	return windivert.Close(handle)
}
