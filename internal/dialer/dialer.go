// Package dialer opens the connections the proxy makes on behalf of a client
// and keeps their traffic out of the redirection. Without it the proxy would
// send its own connections back to itself.
package dialer

import (
	"time"
)

// Dialer opens the connections the proxy makes on behalf of a client.
type Dialer struct {
	// Timeout is the longest a connection may take to be established, zero
	// waits as long as the operating system does.
	Timeout time.Duration
}
