// Package spec carries the arguments of a redirection between the redirect package and the backends that implement it, a package of its own keeps the backends from importing the package that drives them.
package spec

// Ports are the local ports the traffic of the machine is redirected to.
type Ports struct {
	// TCP is the port of the transparent proxy, every outgoing TCP connection is sent to it, 0 leaves the TCP traffic of the machine alone.
	TCP int

	// UDP is the port of the transparent UDP relay, 0 leaves the UDP traffic of the machine alone.
	UDP int

	// DNS is the port of the DNS relay, 0 leaves the DNS traffic of the machine alone. It takes precedence over UDP for port 53.
	//
	// The queries the relay sends on are kept out of the redirection like the rest of the traffic of the proxy, by the sockets of the bypass package, so the queries a client sends to the server of the relay itself are relayed like the queries to any other server.
	DNS int
}

// Family is the address family a Redirector redirects the traffic of, each family has a Redirector of its own.
type Family int

const (
	IPv4 Family = iota
	IPv6
)

func (f Family) String() string {
	if f == IPv6 {
		return "IPv6"
	}
	return "IPv4"
}
