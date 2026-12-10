// Package bypass opens the sockets of the program that serves the redirected traffic, and keeps them out of the redirection. A socket that is opened any other way while the traffic of the machine is redirected is captured like the socket of any other program, and what the proxy sends on behalf of a client would come back to the proxy, over and over.
//
// How a socket is told apart depends on the platform: Linux marks it, macOS sets a byte of the IP header of what it sends and binds it to a port of a reserved range, 40000 to 44999, which is what tells its IPv6 traffic apart, and Windows, which has no mark, binds it to such a port alone.
//
// A socket of this package stays out of the redirection of both address families.
package bypass

import (
	"time"
)

// Dialer dials the connections the redirection leaves alone.
//
// A name is looked up with the resolver of Go over sockets that are left alone as well, the queries of the resolver of the system could be redirected to the DNS relay, which may be waiting for this very connection.
type Dialer struct {
	// Timeout is the longest a connection may take to be established, zero waits as long as the operating system does.
	Timeout time.Duration
}

// NewDialer returns a Dialer without a timeout.
func NewDialer() *Dialer {
	return &Dialer{}
}

// ListenConfig opens the packet sockets the redirection leaves alone.
type ListenConfig struct{}

// NewListenConfig returns a ListenConfig.
func NewListenConfig() *ListenConfig {
	return &ListenConfig{}
}
