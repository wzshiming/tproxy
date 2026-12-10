// Package mark tells the traffic the proxy makes on behalf of a client apart from the traffic of the client itself, so the redirection rules can let the first one out instead of sending it back to the proxy.
//
// How it is done depends on the platform: Linux marks the socket, macOS sets a byte of the IP header and binds the connection to a port of a reserved range as well, which pf matches for the IPv6 traffic, and Windows, which has no mark, binds the connection to such a port alone.
package mark
