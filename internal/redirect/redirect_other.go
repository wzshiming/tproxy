//go:build !linux && !darwin && !windows

package redirect

import "errors"

// BackendName is the mechanism that redirects the traffic, none exists for
// this platform yet.
const BackendName = "none"

// errPacket is why a UDP relay cannot be served, whatever its socket is, nil
// says that the backend redirects the UDP traffic.
var errPacket error

func newBackend(bypassRoutes []string, bypassPorts []int) (Redirector, error) {
	return nil, errors.New("the platform is not supported yet")
}
