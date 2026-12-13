// Package sockets opens the sockets of package bypass, which the redirection leaves alone: Linux marks them, macOS sets a byte of the IP header of what they send and binds them to a port of the reserved ports, and Windows binds them to such a port alone, as the mark.Mark they are given says.
package sockets
