// Package spec carries the arguments of a redirection between the redirect
// package and the backends that implement it, a package of its own keeps the
// backends from importing the package that drives them.
package spec

// Ports are the local ports the traffic of the machine is redirected to.
type Ports struct {
	// TCP is the port of the transparent proxy, every outgoing TCP connection
	// is sent to it.
	TCP int

	// UDP is the port of the transparent UDP relay, 0 leaves the UDP traffic
	// of the machine alone.
	UDP int

	// DNS is the port of the DNS relay, 0 leaves the DNS traffic of the
	// machine alone. It takes precedence over UDP for port 53.
	DNS int

	// DNSHost is the IPv4 address of the upstream DNS server, nothing is
	// redirected to it so the relay does not redirect its own queries.
	DNSHost string
}
