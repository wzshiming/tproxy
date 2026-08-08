// Package pf redirects the traffic of the machine on macOS with the pf(4)
// packet filter, and reads the original destination of a redirected connection
// back from the state pf keeps for it.
package pf
